package tagcount

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/whatap/agentkubenetwork/internal/whatap"
	"github.com/whatap/golib/lang/pack"
)

func noConnection() error {
	return fmt.Errorf("%w: %w", whatap.ErrNoConnection, syscall.ECONNREFUSED)
}

// sendRecorder keeps the time and pack of every Send call. The worker writes
// it while the test reads it, so it is locked.
type sendRecorder struct {
	mu   sync.Mutex
	at   []time.Time
	sent []*pack.TagCountPack
}

func (r *sendRecorder) record(p *pack.TagCountPack) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at, r.sent = append(r.at, time.Now()), append(r.sent, p)
	return len(r.at)
}

func (r *sendRecorder) calls() ([]time.Time, []*pack.TagCountPack) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.at), slices.Clone(r.sent)
}

// refusingSender refuses `refusals` times, then writes.
func refusingSender(refusals int) (*exporterTestSender, *sendRecorder) {
	r := &sendRecorder{}
	sender := &exporterTestSender{closed: make(chan struct{}), send: func(_ context.Context, p *pack.TagCountPack) error {
		if r.record(p) <= refusals {
			return noConnection()
		}
		return nil
	}}
	return sender, r
}

func gaps(at []time.Time) []time.Duration {
	var d []time.Duration
	for i := 1; i < len(at); i++ {
		d = append(d, at[i].Sub(at[i-1]))
	}
	return d
}

func TestExporterRetriesSamePackUntilCollectorAccepts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const refusals = 5
		sender, recorder := refusingSender(refusals)
		exporter, err := NewExporter(sender, ExporterConfig{NodeName: "node", QueueCapacity: 2, DrainTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if err := exporter.Export(exporterTestWindow()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // the first pack is in its retry wait
		// Collection keeps queueing up to capacity during the outage.
		for i := 0; i < 3; i++ {
			if err := exporter.Export(exporterTestWindow()); err != nil {
				t.Fatalf("export during outage: %v", err)
			}
		}
		if s := exporter.Snapshot(); s.Queued != 3 || s.Dropped != 1 || s.Written != 0 || s.Failed != 0 {
			t.Fatalf("queue during outage: %+v", s)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case <-exporter.Failed():
			t.Fatalf("collector refusal failed the exporter: %v", exporter.Err())
		default:
		}
		if exporter.Err() != nil {
			t.Fatal(exporter.Err())
		}
		s := exporter.Snapshot()
		if s.Written != 3 || s.Retries != refusals || s.Failed != 0 || s.Pending != 0 || s.Dropped != 1 {
			t.Fatalf("retry accounting: %+v", s)
		}
		at, sent := recorder.calls()
		if len(sent) != refusals+3 {
			t.Fatalf("send calls = %d", len(sent))
		}
		for i := 1; i <= refusals; i++ {
			if sent[i] != sent[0] {
				t.Fatalf("retry %d sent a different pack", i)
			}
		}
		if sent[refusals+1] == sent[0] || sent[refusals+2] == sent[0] {
			t.Fatal("refused pack was written more than once")
		}
		want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}
		if got := gaps(at)[:refusals]; !slices.Equal(got, want) {
			t.Fatalf("backoff = %v, want %v", got, want)
		}
		// The backoff restarts for the next pack.
		if got := gaps(at)[refusals:]; !slices.Equal(got, []time.Duration{0, 0}) {
			t.Fatalf("later packs waited: %v", got)
		}
		if err := exporter.Close(); !errors.Is(err, ErrQueueLoss) {
			t.Fatalf("Close = %v", err)
		}
	})
}

func TestExporterRetryBackoffIsCapped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const refusals = 9
		sender, recorder := refusingSender(refusals)
		exporter, err := NewExporter(sender, ExporterConfig{NodeName: "node", QueueCapacity: 1, DrainTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if err := exporter.Export(exporterTestWindow()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30, 30}
		for i := range want {
			want[i] *= time.Second
		}
		if at, _ := recorder.calls(); !slices.Equal(gaps(at), want) {
			t.Fatalf("backoff = %v, want %v", gaps(at), want)
		}
		if err := exporter.Close(); err != nil {
			t.Fatal(err)
		}
		if s := exporter.Snapshot(); s.Written != 1 || s.Retries != refusals {
			t.Fatalf("summary: %+v", s)
		}
	})
}

func TestExporterAmbiguousDeliveryIsCountedNotReplayed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var sent []*pack.TagCountPack
		sender := &exporterTestSender{closed: make(chan struct{}), send: func(_ context.Context, p *pack.TagCountPack) error {
			sent = append(sent, p)
			if len(sent) == 1 {
				return fmt.Errorf("%w: %w", whatap.ErrAmbiguousDelivery, syscall.EPIPE)
			}
			return nil
		}}
		exporter, err := NewExporter(sender, ExporterConfig{NodeName: "node", QueueCapacity: 4, DrainTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if err := exporter.Export(exporterTestWindow()); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if exporter.Err() != nil {
			t.Fatalf("ambiguous write stopped the exporter: %v", exporter.Err())
		}
		if err := exporter.Export(exporterTestWindow()); err != nil {
			t.Fatalf("export after ambiguous write: %v", err)
		}
		err = exporter.Close()
		if err == nil || errors.Is(err, ErrDrainTimeout) {
			t.Fatalf("Close must report the unknown delivery: %v", err)
		}
		s := exporter.Snapshot()
		if len(sent) != 3 || sent[1] == sent[0] || s.Failed != 1 || s.Written != 2 || s.Retries != 0 || s.Pending != 0 {
			t.Fatalf("ambiguous pack replayed or miscounted: calls=%d summary=%+v", len(sent), s)
		}
	})
}

func TestExporterTerminalErrorsStillStopWithoutRetry(t *testing.T) {
	for _, terminal := range []error{whatap.ErrClosed, errors.New("whatap: pack identity does not match client"), io.ErrUnexpectedEOF} {
		t.Run(terminal.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				enqueued := make(chan struct{})
				sender := &exporterTestSender{closed: make(chan struct{}), send: func(context.Context, *pack.TagCountPack) error {
					calls++
					<-enqueued
					return terminal
				}}
				exporter, err := NewExporter(sender, ExporterConfig{NodeName: "node", QueueCapacity: 4, DrainTimeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < 2; i++ {
					if err := exporter.Export(exporterTestWindow()); err != nil {
						t.Fatal(err)
					}
				}
				close(enqueued)
				<-exporter.Failed()
				time.Sleep(time.Minute)
				synctest.Wait()
				if err := exporter.Close(); !errors.Is(err, terminal) {
					t.Fatalf("Close = %v", err)
				}
				if s := exporter.Snapshot(); calls != 1 || s.Failed != 1 || s.Retries != 0 || s.Pending != 1 {
					t.Fatalf("terminal error retried or miscounted: calls=%d summary=%+v", calls, s)
				}
			})
		})
	}
}

func TestExporterDrainTimeoutDuringActiveRetry(t *testing.T) {
	for _, tc := range []struct {
		name      string
		result    func(context.Context) error
		ambiguous bool
	}{
		{name: "canceled", result: func(ctx context.Context) error { return ctx.Err() }},
		{name: "closed", result: func(context.Context) error { return whatap.ErrClosed }},
		{name: "ambiguous", ambiguous: true, result: func(ctx context.Context) error {
			return fmt.Errorf("%w: %w", whatap.ErrAmbiguousDelivery, ctx.Err())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const drainTimeout = 2 * time.Second
				active := make(chan struct{})
				recorder := &sendRecorder{}
				sender := &exporterTestSender{closed: make(chan struct{})}
				sender.send = func(ctx context.Context, p *pack.TagCountPack) error {
					switch recorder.record(p) {
					case 1:
						return noConnection()
					case 2:
						close(active)
						<-ctx.Done()
						return tc.result(ctx)
					default:
						return whatap.ErrClosed
					}
				}
				exporter, err := NewExporter(sender, ExporterConfig{NodeName: "node", QueueCapacity: 1, DrainTimeout: drainTimeout})
				if err != nil {
					t.Fatal(err)
				}
				if err := exporter.Export(exporterTestWindow()); err != nil {
					t.Fatal(err)
				}
				select {
				case <-active:
				case <-time.After(5 * time.Second):
					_ = exporter.Close()
					t.Fatal("retry did not start")
				}
				started := time.Now()
				err = exporter.Close()
				select {
				case <-exporter.done:
				default:
					t.Error("Close returned before the export worker exited")
				}
				if !errors.Is(err, ErrDrainTimeout) {
					t.Errorf("Close = %v, want ErrDrainTimeout", err)
				}
				if elapsed := time.Since(started); elapsed != drainTimeout {
					t.Errorf("Close took %v, want %v", elapsed, drainTimeout)
				}
				select {
				case <-sender.closed:
				default:
					t.Error("sender was not closed")
				}
				check := func() {
					t.Helper()
					_, sent := recorder.calls()
					if len(sent) != 2 || sent[0] != sent[1] {
						t.Errorf("want exactly two attempts of the same pack, got %v", sent)
					}
					if err := exporter.Err(); err != nil {
						t.Errorf("terminal exporter error: %v", err)
					}
					s := exporter.Snapshot()
					if s.Queued != 1 || s.Retries != 1 || s.Written != 0 || s.Dropped != 0 {
						t.Errorf("retry accounting: %+v", s)
					}
					if tc.ambiguous {
						if s.Failed != 1 || s.Pending != 0 {
							t.Errorf("ambiguous write must count as failed: %+v", s)
						}
					} else if s.Failed != 0 || s.Pending != 1 {
						t.Errorf("unwritten pack must stay pending: %+v", s)
					}
				}
				check()
				synctest.Wait()
				check()
			})
		})
	}
}

func TestExporterCloseDuringRetryBackoffIsBoundedByDrainTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, recorder := refusingSender(1 << 30)
		exporter, err := NewExporter(sender, ExporterConfig{NodeName: "node", QueueCapacity: 2, DrainTimeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			if err := exporter.Export(exporterTestWindow()); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(40 * time.Second) // in a 30s backoff wait
		synctest.Wait()
		before, _ := recorder.calls()
		calls := len(before)
		started := time.Now()
		err = exporter.Close()
		if !errors.Is(err, ErrDrainTimeout) {
			t.Fatalf("Close = %v", err)
		}
		if elapsed := time.Since(started); elapsed != 5*time.Second {
			t.Fatalf("Close took %v, want the 5s drain timeout", elapsed)
		}
		synctest.Wait()
		select {
		case <-exporter.done:
		default:
			t.Fatal("export worker kept waiting after cancellation")
		}
		select {
		case <-sender.closed:
		default:
			t.Fatal("sender was not closed")
		}
		if after, _ := recorder.calls(); len(after) != calls {
			t.Fatalf("sent after cancellation: %d -> %d", calls, len(after))
		}
		if s := exporter.Snapshot(); s.Pending != 2 || s.Failed != 0 || s.Written != 0 || s.Retries != uint64(calls) {
			t.Fatalf("unwritten packs must stay pending: %+v", s)
		}
	})
}

func TestExporterDrainDeliversAfterCollectorReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, _ := refusingSender(3) // 1s+2s+4s of backoff
		exporter, err := NewExporter(sender, ExporterConfig{NodeName: "node", QueueCapacity: 2, DrainTimeout: 10 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if err := exporter.Export(exporterTestWindow()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		started := time.Now()
		if err := exporter.Close(); err != nil {
			t.Fatalf("Close = %v", err)
		}
		if elapsed := time.Since(started); elapsed != 7*time.Second {
			t.Fatalf("drain took %v", elapsed)
		}
		if s := exporter.Snapshot(); s.Written != 1 || s.Retries != 3 || s.Pending != 0 {
			t.Fatalf("summary: %+v", s)
		}
	})
}
