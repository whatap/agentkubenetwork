package main

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/whatap/agentkubenetwork/internal/tagcount"
	"github.com/whatap/golib/lang/pack"
)

type heartbeatTestSender struct {
	mu      sync.Mutex
	packets []*pack.TagCountPack
}

func (s *heartbeatTestSender) Identity() (int64, int32) { return 123, 456 }
func (s *heartbeatTestSender) Send(_ context.Context, p *pack.TagCountPack) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packets = append(s.packets, p)
	return nil
}
func (s *heartbeatTestSender) Close() error { return nil }
func (s *heartbeatTestSender) sent() []*pack.TagCountPack {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*pack.TagCountPack(nil), s.packets...)
}

func TestAgentHeartbeatCancelledBeforeStart(t *testing.T) {
	setVersionForTest(t, "0.2.0-cancelled")
	synctest.Test(t, func(t *testing.T) {
		sender := &heartbeatTestSender{}
		exporter, err := tagcount.NewExporter(sender, tagcount.ExporterConfig{NodeName: "node", QueueCapacity: 4, DrainTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		started := time.Now()
		cancel() // Shutdown began during an otherwise successful attach.
		stop := startAgentHeartbeat(ctx, exporter, tagcount.AgentHeartbeat{NodeName: "node", Version: version, StartedAt: started, PodIdentity: true}, heartbeatInterval)
		synctest.Wait()
		time.Sleep(2 * heartbeatInterval)
		synctest.Wait()
		stop()
		stop()
		if err := exporter.Close(); err != nil {
			t.Fatal(err)
		}
		if got := exporter.Snapshot().Queued; got != 0 {
			t.Errorf("queued %d heartbeats after cancellation, want 0", got)
		}
		if got := len(sender.sent()); got != 0 {
			t.Errorf("delivered %d heartbeats after cancellation, want 0", got)
		}
	})
}

// The cadence runs on synctest's fake clock through the real bounded exporter:
// one heartbeat at once, the next exactly one interval later, none after
// shutdown begins.
func TestAgentHeartbeatCadence(t *testing.T) {
	for _, shutdown := range []string{"context", "stop"} {
		t.Run(shutdown, func(t *testing.T) {
			setVersionForTest(t, "0.2.0-cadence")
			synctest.Test(t, func(t *testing.T) {
				time.Sleep(30 * time.Second) // start mid-minute: 2000-01-01T00:00:30Z
				started := time.Now()
				sender := &heartbeatTestSender{}
				exporter, err := tagcount.NewExporter(sender, tagcount.ExporterConfig{NodeName: "node", QueueCapacity: 4, DrainTimeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				stop := startAgentHeartbeat(ctx, exporter, tagcount.AgentHeartbeat{NodeName: "node", Version: version, StartedAt: started, PodIdentity: true}, heartbeatInterval)
				synctest.Wait()
				packets := sender.sent()
				if len(packets) != 1 {
					t.Fatalf("got %d heartbeats right after start, want 1", len(packets))
				}
				assertCadenceHeartbeat(t, packets[0], started.Truncate(time.Minute), 0, 0)

				time.Sleep(heartbeatInterval - time.Millisecond)
				synctest.Wait()
				if got := len(sender.sent()); got != 1 {
					t.Fatalf("got %d heartbeats before one interval, want 1", got)
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				packets = sender.sent()
				if len(packets) != 2 {
					t.Fatalf("got %d heartbeats after one interval, want 2", len(packets))
				}
				// The second row reports the first as queued and written.
				assertCadenceHeartbeat(t, packets[1], started.Add(time.Minute).Truncate(time.Minute), time.Minute, 1)

				if shutdown == "context" {
					cancel()
				} else {
					stop()
				}
				synctest.Wait()
				time.Sleep(10 * heartbeatInterval)
				synctest.Wait()
				if got := len(sender.sent()); got != 2 {
					t.Fatalf("got %d heartbeats after shutdown began, want 2", got)
				}
				stop() // idempotent with an already cancelled context
				if err := exporter.Close(); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func assertCadenceHeartbeat(t *testing.T, p *pack.TagCountPack, minute time.Time, uptime time.Duration, counters int64) {
	t.Helper()
	if p.Category != tagcount.AgentCategory || p.Time != minute.UnixMilli() {
		t.Fatalf("heartbeat %s at %d, want %s at %d", p.Category, p.Time, tagcount.AgentCategory, minute.UnixMilli())
	}
	if got := p.Tags.GetString("agent_version"); got != version || got != "0.2.0-cadence" {
		t.Fatalf("agent_version = %q, want the build version %q", got, version)
	}
	if p.Tags.GetString("observer_node") != "node" || p.Tags.GetString("schema") != tagcount.AgentSchema || p.Tags.ContainsKey("cluster_id") {
		t.Fatal("heartbeat identity tags are wrong")
	}
	if p.Data.GetLong("uptime_ms") != uptime.Milliseconds() || p.Data.GetLong("queued") != counters || p.Data.GetLong("written") != counters || p.Data.GetLong("pod_identity") != 1 {
		t.Fatalf("uptime_ms=%d queued=%d written=%d, want %d/%d", p.Data.GetLong("uptime_ms"), p.Data.GetLong("queued"), p.Data.GetLong("written"), uptime.Milliseconds(), counters)
	}
}
