package tagcount

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/whatap/golib/lang/pack"
)

func agentHeartbeatForTest() AgentHeartbeat {
	started := time.Date(2026, 12, 16, 3, 4, 5, 678_000_000, time.UTC)
	return AgentHeartbeat{
		NodeName: "worker-1", Version: "0.2.0", StartedAt: started,
		// Reported in KST to prove truncation is to the UTC minute of the instant.
		Now:         started.Add(2*time.Minute + 30*time.Second + 500*time.Millisecond).In(time.FixedZone("KST", 9*3600)),
		PodIdentity: true, RouterObserver: true,
		Summary: Summary{Queued: 40, Written: 30, Failed: 2, Dropped: 5, Pending: 8, SkippedPartial: 99},
	}
}

func TestPackForAgentHeartbeatTagsAndFields(t *testing.T) {
	if AgentCategory != "kube_network_agent_v1alpha1" || AgentSchema != "network.agent/v1alpha1" {
		t.Fatalf("contract names changed: %s %s", AgentCategory, AgentSchema)
	}
	withTopology := agentHeartbeatForTest()
	withTopology.TopologySummary, withTopology.ClusterID = true, "prod-seoul"
	for _, tc := range []struct {
		name      string
		heartbeat AgentHeartbeat
		tags      map[string]string
		fields    map[string]int64
	}{
		{
			name: "no topology", heartbeat: agentHeartbeatForTest(),
			tags:   map[string]string{"schema": "network.agent/v1alpha1", "observer_node": "worker-1", "agent_version": "0.2.0"},
			fields: map[string]int64{"topology_summary": 0, "router_observer": 1, "pod_identity": 1},
		},
		{
			name: "topology", heartbeat: withTopology,
			tags:   map[string]string{"schema": "network.agent/v1alpha1", "observer_node": "worker-1", "agent_version": "0.2.0", "cluster_id": "prod-seoul"},
			fields: map[string]int64{"topology_summary": 1, "router_observer": 1, "pod_identity": 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := PackForAgentHeartbeat(tc.heartbeat, 123, 456)
			if err != nil {
				t.Fatal(err)
			}
			wantTime := time.Date(2026, 12, 16, 3, 6, 0, 0, time.UTC).UnixMilli()
			if p.Category != "kube_network_agent_v1alpha1" || p.Pcode != 123 || p.Oid != 456 || p.Time != wantTime {
				t.Fatalf("envelope = %s %d/%d time %d, want time %d", p.Category, p.Pcode, p.Oid, p.Time, wantTime)
			}
			for key, want := range tc.tags {
				if got := p.Tags.GetString(key); got != want {
					t.Errorf("tag %s = %q, want %q", key, got, want)
				}
			}
			fields := map[string]int64{
				"started_at_ms": time.Date(2026, 12, 16, 3, 4, 5, 678_000_000, time.UTC).UnixMilli(),
				"uptime_ms":     150_500,
				"queued":        40, "written": 30, "failed": 2, "dropped": 5, "pending": 8,
				"heartbeat_record_count": 1,
			}
			for key, value := range tc.fields {
				fields[key] = value
			}
			for key, want := range fields {
				if !p.Data.ContainsKey(key) {
					t.Errorf("field %s missing", key)
				} else if got := p.Data.GetLong(key); got != want {
					t.Errorf("field %s = %d, want %d", key, got, want)
				}
			}
			if p.Tags.Size() != len(tc.tags) || p.Data.Size() != len(fields) {
				t.Fatalf("unexpected extra tags or fields: tags=%d fields=%d", p.Tags.Size(), p.Data.Size())
			}
		})
	}
}

func TestPackForAgentHeartbeatRejects(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	for _, tc := range []struct {
		name   string
		pcode  int64
		oid    int32
		modify func(*AgentHeartbeat)
	}{
		{"zero pcode", 0, 456, nil},
		{"negative pcode", -1, 456, nil},
		{"zero oid", 123, 0, nil},
		{"empty node", 123, 456, func(h *AgentHeartbeat) { h.NodeName = "" }},
		{"long node", 123, 456, func(h *AgentHeartbeat) { h.NodeName = long(254) }},
		{"node whitespace", 123, 456, func(h *AgentHeartbeat) { h.NodeName = "worker 1" }},
		{"empty version", 123, 456, func(h *AgentHeartbeat) { h.Version = "" }},
		{"long version", 123, 456, func(h *AgentHeartbeat) { h.Version = long(65) }},
		{"version whitespace", 123, 456, func(h *AgentHeartbeat) { h.Version = "0.2.0 dirty" }},
		{"version non-ascii", 123, 456, func(h *AgentHeartbeat) { h.Version = "0.2.0\u00e9" }},
		{"cluster without topology", 123, 456, func(h *AgentHeartbeat) { h.ClusterID = "prod" }},
		{"topology without cluster", 123, 456, func(h *AgentHeartbeat) { h.TopologySummary = true }},
		{"long cluster", 123, 456, func(h *AgentHeartbeat) { h.TopologySummary, h.ClusterID = true, long(254) }},
		{"cluster whitespace", 123, 456, func(h *AgentHeartbeat) { h.TopologySummary, h.ClusterID = true, "prod seoul" }},
		{"zero start", 123, 456, func(h *AgentHeartbeat) { h.StartedAt = time.Time{} }},
		{"zero now", 123, 456, func(h *AgentHeartbeat) { h.Now = time.Time{} }},
		{"pre-epoch", 123, 456, func(h *AgentHeartbeat) { h.StartedAt = time.Unix(-1, 0) }},
		{"far future", 123, 456, func(h *AgentHeartbeat) { h.Now = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"now before start", 123, 456, func(h *AgentHeartbeat) { h.Now = h.StartedAt.Add(-time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := agentHeartbeatForTest()
			if tc.modify != nil {
				tc.modify(&h)
			}
			if p, err := PackForAgentHeartbeat(h, tc.pcode, tc.oid); err == nil {
				t.Fatalf("accepted invalid heartbeat: %+v", p)
			}
		})
	}
	// Bounds are inclusive.
	h := agentHeartbeatForTest()
	h.NodeName, h.Version, h.TopologySummary, h.ClusterID = long(253), long(64), true, long(253)
	if _, err := PackForAgentHeartbeat(h, 123, 456); err != nil {
		t.Fatalf("rejected maximum-length tokens: %v", err)
	}
}

func TestExporterCountsAHeartbeatAgainstAFullQueueAsDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var sent []*pack.TagCountPack
		sender := &exporterTestSender{closed: make(chan struct{}), send: func(ctx context.Context, p *pack.TagCountPack) error {
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			sent = append(sent, p)
			return nil
		}}
		exporter, err := NewExporter(sender, ExporterConfig{NodeName: "worker-1", QueueCapacity: 1, DrainTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		h := agentHeartbeatForTest()
		h.StartedAt, h.Now = time.Now(), time.Now()
		for range 3 { // one in flight, one queued, one with no room
			if err := exporter.ExportAgentHeartbeat(h); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if got := exporter.Snapshot(); got.Queued != 2 || got.Dropped != 1 {
			t.Fatalf("full queue was not counted as a drop: %+v", got)
		}
		other := h
		other.NodeName = "worker-2"
		if err := exporter.ExportAgentHeartbeat(other); err == nil {
			t.Fatal("accepted a heartbeat for another node")
		}
		close(release)
		if err := exporter.Close(); !errors.Is(err, ErrQueueLoss) {
			t.Fatalf("drop not reported at close: %v", err)
		}
		if len(sent) != 2 || sent[0].Category != AgentCategory {
			t.Fatalf("sent %d heartbeats", len(sent))
		}
		if err := exporter.ExportAgentHeartbeat(h); !errors.Is(err, ErrClosed) {
			t.Fatalf("closed exporter accepted a heartbeat: %v", err)
		}
	})
}
