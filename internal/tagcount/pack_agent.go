package tagcount

import (
	"errors"
	"math"
	"time"

	"github.com/whatap/golib/lang/pack"
)

const (
	AgentCategory = "kube_network_agent_v1alpha1"
	AgentSchema   = "network.agent/v1alpha1"
)

// AgentHeartbeat is one node's agent state at one moment: build version,
// enabled features and cumulative exporter counters. It is bounded per node
// and never names an edge, Pod, request, PID, command line, payload or address.
type AgentHeartbeat struct {
	NodeName string
	Version  string
	// ClusterID is the topology cluster ID. It is set exactly when
	// TopologySummary is on.
	ClusterID       string
	StartedAt       time.Time
	Now             time.Time
	TopologySummary bool
	RouterObserver  bool
	PodIdentity     bool
	// Summary holds cumulative exporter counters since process start.
	Summary Summary
}

// PackForAgentHeartbeat builds one kube_network_agent_v1alpha1 row. Its time is
// Now truncated to the UTC minute, so a node has at most one row per minute.
func PackForAgentHeartbeat(h AgentHeartbeat, pcode int64, oid int32) (*pack.TagCountPack, error) {
	if pcode <= 0 || oid == 0 {
		return nil, errors.New("positive project code and nonzero object ID are required")
	}
	if !validCoverageToken(h.NodeName, 253) {
		return nil, errors.New("agent heartbeat node must be 1..253 printable non-whitespace ASCII bytes")
	}
	if !validCoverageToken(h.Version, 64) {
		return nil, errors.New("agent version must be 1..64 printable non-whitespace ASCII bytes")
	}
	if h.TopologySummary != (h.ClusterID != "") || (h.ClusterID != "" && !validCoverageToken(h.ClusterID, 253)) {
		return nil, errors.New("agent heartbeat cluster ID must be 1..253 printable non-whitespace ASCII bytes, present only with topology summary")
	}
	for _, at := range []time.Time{h.StartedAt, h.Now} {
		if at.IsZero() || at.UnixMilli() <= 0 || at.Year() > 9999 {
			return nil, errors.New("invalid agent heartbeat time")
		}
	}
	if h.Now.Before(h.StartedAt) {
		return nil, errors.New("agent heartbeat time precedes agent start")
	}
	p := pack.NewTagCountPack()
	p.Pcode, p.Oid, p.Category = pcode, oid, AgentCategory
	p.Time = h.Now.UTC().Truncate(time.Minute).UnixMilli()
	p.Tags.PutString("schema", AgentSchema)
	p.Tags.PutString("observer_node", h.NodeName)
	p.Tags.PutString("agent_version", h.Version)
	if h.ClusterID != "" {
		p.Tags.PutString("cluster_id", h.ClusterID)
	}
	p.Data.PutLong("started_at_ms", h.StartedAt.UnixMilli())
	p.Data.PutLong("uptime_ms", h.Now.Sub(h.StartedAt).Milliseconds())
	for _, flag := range []struct {
		key   string
		value bool
	}{{"topology_summary", h.TopologySummary}, {"router_observer", h.RouterObserver}, {"pod_identity", h.PodIdentity}} {
		var n int64
		if flag.value {
			n = 1
		}
		p.Data.PutLong(flag.key, n)
	}
	for _, counter := range []struct {
		key   string
		value uint64
	}{{"queued", h.Summary.Queued}, {"written", h.Summary.Written}, {"failed", h.Summary.Failed}, {"dropped", h.Summary.Dropped}, {"pending", h.Summary.Pending}} {
		p.Data.PutLong(counter.key, int64(min(counter.value, math.MaxInt64)))
	}
	p.Data.PutLong("heartbeat_record_count", 1)
	return p, nil
}

// ExportAgentHeartbeat queues one heartbeat through the same bounded queue as
// every other record. It never waits for room: a full queue counts it in
// Dropped like any other record, and nothing retries it.
func (e *Exporter) ExportAgentHeartbeat(h AgentHeartbeat) error {
	return e.exportEvent(h.NodeName, func() (*pack.TagCountPack, error) {
		return PackForAgentHeartbeat(h, e.pcode, e.oid)
	})
}
