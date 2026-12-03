// Package podidentity enriches L4 observations from a current Pod informer cache.
package podidentity

import (
	"github.com/whatap/agentkubenetwork/internal/flow"
	core "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"
	"net/netip"
	"strings"
	"time"
)

type Cache struct {
	index     cache.Indexer
	synced    func() bool
	workloads *workloadCache
	// routerLocal is nil unless router-observer attribution was requested.
	routerLocal LocalAddresses
}

func Indexers() cache.Indexers {
	return cache.Indexers{"ip": func(obj any) ([]string, error) {
		p := obj.(*core.Pod)
		keys := map[string]bool{}
		keys[ipKey(p.Status.PodIP)] = true
		for _, ip := range p.Status.PodIPs {
			keys[ipKey(ip.IP)] = true
		}
		return nonempty(keys), nil
	}, "container": func(obj any) ([]string, error) {
		p := obj.(*core.Pod)
		keys := map[string]bool{}
		for _, statuses := range [][]core.ContainerStatus{p.Status.ContainerStatuses, p.Status.InitContainerStatuses, p.Status.EphemeralContainerStatuses} {
			for _, s := range statuses {
				keys[containerKey(s.ContainerID)] = true
			}
		}
		return nonempty(keys), nil
	}}
}
func nonempty(keys map[string]bool) []string {
	var out []string
	for k := range keys {
		if k != "" {
			out = append(out, k)
		}
	}
	return out
}
func ipKey(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	return a.Unmap().String()
}
func containerKey(s string) string {
	if _, id, ok := strings.Cut(s, "://"); ok {
		return id
	}
	return s
}
func (c *Cache) lookup(index, key string, at time.Time) *flow.Pod {
	_, result := c.lookupObject(index, key, at)
	return result
}

// lookupObject also returns the cached object the identity was derived from.
// Callers must treat it as read-only.
func (c *Cache) lookupObject(index, key string, at time.Time) (*core.Pod, *flow.Pod) {
	if key == "" || !c.synced() {
		return nil, nil
	}
	objects, err := c.index.ByIndex(index, key)
	if err != nil || len(objects) != 1 {
		return nil, nil
	}
	p := objects[0].(*core.Pod)
	// Host-network IPs are shared, but a unique container still identifies its observer.
	if p.UID == "" || (index == "ip" && p.Spec.HostNetwork) || (!at.IsZero() && !p.CreationTimestamp.IsZero() && at.Before(p.CreationTimestamp.Time)) {
		return nil, nil
	}
	result := &flow.Pod{UID: string(p.UID), Namespace: p.Namespace, Name: p.Name}
	if c.workloads != nil {
		c.workloads.resolve(p, result, at)
	}
	return p, result
}
func (c *Cache) Enrich(o *flow.Observation) {
	source, destination := o.Flow.Source.Address, o.Flow.Destination.Address
	if o.SourceResolved != nil {
		source = o.SourceResolved.Address
	}
	if o.DestinationResolved != nil {
		destination = o.DestinationResolved.Address
	}
	o.ObserverPod = nil
	var observer *core.Pod
	if o.Process != nil {
		observer, o.ObserverPod = c.lookupObject("container", containerKey(o.Process.ContainerID), o.ObservedAt)
	}
	o.SourcePod = c.lookup("ip", ipKey(source), o.ObservedAt)
	o.DestinationPod = c.lookup("ip", ipKey(destination), o.ObservedAt)
	c.attributeRouterObserver(o, observer)
}
