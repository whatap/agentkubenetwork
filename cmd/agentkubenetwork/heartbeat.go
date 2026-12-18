package main

import (
	"context"
	"time"

	"github.com/whatap/agentkubenetwork/internal/tagcount"
)

// heartbeatInterval is the cadence of kube_network_agent_v1alpha1 rows: with
// minute-truncated times, one row per node per minute.
const heartbeatInterval = time.Minute

type heartbeatExporter interface {
	Snapshot() tagcount.Summary
	ExportAgentHeartbeat(tagcount.AgentHeartbeat) error
}

// Unless already canceled, startAgentHeartbeat queues one heartbeat before
// returning and then one per
// interval until ctx ends (shutdown begins) or stop is called. stop joins the
// goroutine, so no heartbeat is queued after it returns; callers stop it
// before the final drain, which keeps shutdown bounded by the drain timeout.
func startAgentHeartbeat(parent context.Context, exporter heartbeatExporter, base tagcount.AgentHeartbeat, interval time.Duration) (stop func()) {
	if parent.Err() != nil {
		return func() {}
	}
	beat := func() {
		h := base
		h.Summary = exporter.Snapshot()
		h.Now = time.Now()
		// A full queue counts the heartbeat as dropped; a closed or failed
		// exporter reports its own terminal state. Nothing is retried here.
		_ = exporter.ExportAgentHeartbeat(h)
	}
	beat()
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if ctx.Err() != nil {
					return
				}
				beat()
			}
		}
	}()
	return func() { cancel(); <-done }
}
