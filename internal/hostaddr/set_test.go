package hostaddr

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func addrs(cidrs ...string) []net.Addr {
	var out []net.Addr
	for _, cidr := range cidrs {
		ip, network, err := net.ParseCIDR(cidr)
		if err != nil {
			panic(err)
		}
		out = append(out, &net.IPNet{IP: ip, Mask: network.Mask})
	}
	return out
}

func contains(s *Set, address string) bool { return s.Contains(netip.MustParseAddr(address)) }

func TestSetHoldsInterfaceAddressesButNotLoopback(t *testing.T) {
	list := func() ([]net.Addr, error) {
		return append(addrs("127.0.0.1/8", "::1/128", "192.0.2.14/24", "10.131.0.2/23", "169.254.0.2/17", "2001:db8::14/64", "0.0.0.0/0"),
			&net.IPAddr{IP: net.ParseIP("10.9.9.9")}, &net.UnixAddr{Name: "ignored"}), nil
	}
	s := &Set{}
	if err := s.refresh(list); err != nil {
		t.Fatal(err)
	}
	for _, local := range []string{"192.0.2.14", "10.131.0.2", "169.254.0.2", "2001:db8::14", "10.9.9.9", "::ffff:10.131.0.2"} {
		if !contains(s, local) {
			t.Errorf("%s must be node-local", local)
		}
	}
	for _, other := range []string{"127.0.0.1", "::1", "0.0.0.0", "192.0.2.15", "10.131.0.3"} {
		if contains(s, other) {
			t.Errorf("%s must not be node-local", other)
		}
	}
	if (&Set{}).Contains(netip.MustParseAddr("192.0.2.14")) || (*Set)(nil).Contains(netip.MustParseAddr("192.0.2.14")) {
		t.Error("an unread set must contain nothing")
	}
}

// A failed read must not leave earlier addresses in place: an address that
// moved to another node would keep attributing its traffic to this one.
func TestSetForgetsAddressesWhenTheReadFails(t *testing.T) {
	s := &Set{}
	if err := s.refresh(func() ([]net.Addr, error) { return addrs("192.0.2.14/24"), nil }); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("netlink unavailable")
	if err := s.refresh(func() ([]net.Addr, error) { return nil, failure }); !errors.Is(err, failure) {
		t.Fatalf("refresh error = %v", err)
	}
	if contains(s, "192.0.2.14") {
		t.Fatal("stale address survived a failed read")
	}
}

func TestStartReadsOnceThenRefreshesUntilStopped(t *testing.T) {
	var calls atomic.Int64
	list := func() ([]net.Addr, error) {
		if calls.Add(1) == 1 {
			return addrs("192.0.2.14/24"), nil
		}
		return addrs("192.0.2.99/24"), nil
	}
	s, stop, err := start(context.Background(), time.Millisecond, list)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() < 1 {
		t.Fatal("the first read must finish before start returns")
	}
	deadline := time.Now().Add(5 * time.Second)
	for !contains(s, "192.0.2.99") {
		if time.Now().After(deadline) {
			t.Fatal("address change was never picked up")
		}
		time.Sleep(time.Millisecond)
	}
	if contains(s, "192.0.2.14") {
		t.Fatal("removed address still reported")
	}
	stop()
	after := calls.Load()
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != after {
		t.Fatal("refresh continued after stop returned")
	}
	if contains(s, "192.0.2.99") {
		t.Fatal("a stopped set must contain nothing")
	}
}

// Without the join, a read that finishes after stop would repopulate the set.
func TestStopWaitsForAReadInFlight(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	list := func() ([]net.Addr, error) {
		if calls.Add(1) == 2 {
			close(entered)
			<-release
		}
		return addrs("192.0.2.14/24"), nil
	}
	s, stop, err := start(context.Background(), time.Millisecond, list)
	if err != nil {
		t.Fatal(err)
	}
	<-entered
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop returned while a read was in flight")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop never returned")
	}
	if contains(s, "192.0.2.14") {
		t.Fatal("a read that finished after stop repopulated the set")
	}
}

func TestStartRejectsUnreadableInterfacesAndBadIntervals(t *testing.T) {
	failure := errors.New("no interfaces")
	if _, _, err := start(context.Background(), time.Second, func() ([]net.Addr, error) { return nil, failure }); !errors.Is(err, failure) {
		t.Fatalf("first read error = %v", err)
	}
	if _, _, err := start(context.Background(), 0, func() ([]net.Addr, error) { return nil, nil }); err == nil {
		t.Fatal("zero interval accepted")
	}
	if _, _, err := start(nil, time.Second, func() ([]net.Addr, error) { return nil, nil }); err == nil {
		t.Fatal("nil context accepted")
	}
}
