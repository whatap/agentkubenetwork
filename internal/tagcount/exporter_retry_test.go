package tagcount

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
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

// refusingSender refuses `refusals` times, then writes. It records the time and
// pack of every call.
func refusingSender(refusals int) (*exporterTestSender, *[]time.Time, *[]*pack.TagCountPack) {
	var at []time.Time
	var sent []*pack.TagCountPack
	sender := &exporterTestSender{closed: make(chan struct{}), send: func(_ context.Context, p *pack.TagCountPack) error {
		at, sent = append(at, time.Now()), append(sent, p)
		if len(at) <= refusals {
			return noConnection()
		}
		return nil
	}}
	return sender, &at, &sent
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
		sender, at, sent := refusingSender(refusals)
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
		if len(*sent) != refusals+3 {
			t.Fatalf("send calls = %d", len(*sent))
		}
		for i := 1; i <= refusals; i++ {
			if (*sent)[i] != (*sent)[0] {
				t.Fatalf("retry %d sent a different pack", i)
			}
		}
		if (*sent)[refusals+1] == (*sent)[0] || (*sent)[refusals+2] == (*sent)[0] {
			t.Fatal("refused pack was written more than once")
		}
		want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second}
		if got := gaps(*at)[:refusals]; !slices.Equal(got, want) {
			t.Fatalf("backoff = %v, want %v", got, want)
		}
		// The backoff restarts for the next pack.
		if got := gaps(*at)[refusals:]; !slices.Equal(got, []time.Duration{0, 0}) {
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
		sender, at, _ := refusingSender(refusals)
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
		if got := gaps(*at); !slices.Equal(got, want) {
			t.Fatalf("backoff = %v, want %v", got, want)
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
				sender := &exporterTestSender{closed: make(chan struct{}), send: func(context.Context, *pack.TagCountPack) error {
					calls++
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

func TestExporterCloseDuringRetryBackoffIsBoundedByDrainTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, at, _ := refusingSender(1 << 30)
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
		calls := len(*at)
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
		if len(*at) != calls {
			t.Fatalf("sent after cancellation: %d -> %d", calls, len(*at))
		}
		if s := exporter.Snapshot(); s.Pending != 2 || s.Failed != 0 || s.Written != 0 || s.Retries != uint64(calls) {
			t.Fatalf("unwritten packs must stay pending: %+v", s)
		}
	})
}

func TestExporterDrainDeliversAfterCollectorReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender, _, _ := refusingSender(3) // 1s+2s+4s of backoff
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
