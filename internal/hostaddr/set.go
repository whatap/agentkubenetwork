// Package hostaddr tracks the addresses assigned to this node's interfaces.
package hostaddr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

// Set is a periodically replaced snapshot. The zero value contains nothing.
type Set struct {
	current atomic.Pointer[map[netip.Addr]struct{}]
}

// Contains never reports loopback or unspecified addresses.
func (s *Set) Contains(address netip.Addr) bool {
	if s == nil {
		return false
	}
	current := s.current.Load()
	if current == nil {
		return false
	}
	_, ok := (*current)[address.Unmap().WithZone("")]
	return ok
}

// refresh replaces the snapshot. A failed read empties it instead of keeping
// addresses that may have moved to another node; the next read restores it.
func (s *Set) refresh(list func() ([]net.Addr, error)) error {
	listed, err := list()
	if err != nil {
		s.current.Store(nil)
		return err
	}
	next := make(map[netip.Addr]struct{}, len(listed))
	for _, entry := range listed {
		var ip net.IP
		switch value := entry.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		default:
			continue
		}
		address, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		address = address.Unmap()
		if address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() {
			continue
		}
		next[address] = struct{}{}
	}
	s.current.Store(&next)
	return nil
}

// Start reads the interface addresses of the current network namespace before
// it returns, then again every interval. In a host-network Pod that namespace
// is the node's. The returned stop joins the refresher and empties the set.
func Start(ctx context.Context, interval time.Duration) (*Set, func(), error) {
	return start(ctx, interval, net.InterfaceAddrs)
}

func start(parent context.Context, interval time.Duration, list func() ([]net.Addr, error)) (*Set, func(), error) {
	if parent == nil || interval <= 0 || list == nil {
		return nil, nil, errors.New("host addresses require a context, a positive interval and a reader")
	}
	s := &Set{}
	if err := s.refresh(list); err != nil {
		return nil, nil, fmt.Errorf("read interface addresses: %w", err)
	}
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
				_ = s.refresh(list) // a failure empties the set until the next tick
			}
		}
	}()
	return s, func() { cancel(); <-done; s.current.Store(nil) }, nil
}
