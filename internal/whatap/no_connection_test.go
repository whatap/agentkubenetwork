package whatap

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// ErrNoConnection marks only outcomes where no data frame was written, so a
// caller may send the same pack again.
func TestSendMarksNoConnectionOnlyWhenNothingWasWritten(t *testing.T) {
	blackhole := func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	for _, tc := range []struct {
		name         string
		dial         func(context.Context, string, string) (net.Conn, error)
		ctx          func() (context.Context, context.CancelFunc)
		closeClient  bool
		want         error
		noConnection bool
	}{
		{name: "every server refuses", noConnection: true, want: syscall.ECONNREFUSED,
			dial: func(context.Context, string, string) (net.Conn, error) { return nil, syscall.ECONNREFUSED }},
		{name: "request timeout while connecting", noConnection: true, want: context.DeadlineExceeded, dial: blackhole},
		{name: "caller deadline while connecting", want: context.DeadlineExceeded, dial: blackhole,
			ctx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 50*time.Millisecond)
			}},
		{name: "caller cancel while connecting", want: context.Canceled, dial: blackhole,
			ctx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(50*time.Millisecond, cancel)
				return ctx, cancel
			}},
		{name: "client closed while connecting", want: ErrClosed, dial: blackhole, closeClient: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Servers = []string{"127.0.0.1:1", "127.0.0.1:2"}
			cfg.Timeout = 200 * time.Millisecond
			c := testClient(t, cfg)
			c.dialContext = tc.dial
			ctx, cancel := context.Background(), context.CancelFunc(func() {})
			if tc.ctx != nil {
				ctx, cancel = tc.ctx()
			}
			defer cancel()
			if tc.closeClient {
				time.AfterFunc(50*time.Millisecond, func() { _ = c.Close() })
			}
			err := c.Send(ctx, testPack(1))
			if !errors.Is(err, tc.want) || errors.Is(err, ErrNoConnection) != tc.noConnection || errors.Is(err, ErrAmbiguousDelivery) {
				t.Fatalf("Send = %v; want %v with ErrNoConnection=%v", err, tc.want, tc.noConnection)
			}
		})
	}
}
