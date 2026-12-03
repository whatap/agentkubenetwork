package podidentity

import (
	"net/netip"
	"testing"
	"time"

	"github.com/whatap/agentkubenetwork/internal/flow"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
)

type localSet map[string]bool

func (s localSet) Contains(a netip.Addr) bool { return s[a.String()] }

// A worker node: node IP, OVN management port, OVN masquerade address.
var routerNode = localSet{"192.0.2.14": true, "10.131.0.2": true, "169.254.0.2": true, "127.0.0.1": true, "::1": true}

func routerPod() *core.Pod {
	p := pod("router", "192.0.2.14")
	p.Namespace = "openshift-ingress"
	p.Spec.HostNetwork = true
	p.Labels = map[string]string{IngressControllerLabel: "default"}
	p.Status.ContainerStatuses = []core.ContainerStatus{{ContainerID: "cri-o://router-container"}}
	return p
}

func routerCache(t *testing.T, local LocalAddresses, pods ...*core.Pod) *Cache {
	t.Helper()
	index := cache.NewIndexer(cache.MetaNamespaceKeyFunc, Indexers())
	for _, p := range pods {
		if err := index.Add(p); err != nil {
			t.Fatal(err)
		}
	}
	c := &Cache{index: index, synced: func() bool { return true }}
	if local != nil {
		c.AttributeRouterObserver(local)
	}
	return c
}

func routerObservation(source, destination string) flow.Observation {
	return flow.Observation{ObservedAt: time.Unix(100, 0), Process: &flow.Process{ContainerID: "router-container"},
		Flow: flow.FlowKey{Direction: "connection", Source: flow.Endpoint{Address: source, Port: 41000}, Destination: flow.Endpoint{Address: destination, Port: 8080}}}
}

func TestRouterObserverAttributionIsOffByDefault(t *testing.T) {
	c := routerCache(t, nil, routerPod(), pod("backend", "10.128.2.53"))
	o := routerObservation("10.131.0.2", "10.128.2.53")
	c.Enrich(&o)
	if o.SourcePod != nil {
		t.Fatalf("host address attributed without opt-in: %+v", o.SourcePod)
	}
	if o.ObserverPod == nil || o.ObserverPod.UID != "router" || o.ObserverPod.Role != "" {
		t.Fatalf("observer must stay a plain identity: %+v", o.ObserverPod)
	}
	if o.DestinationPod == nil || o.DestinationPod.UID != "backend" {
		t.Fatalf("backend identity lost: %+v", o.DestinationPod)
	}
}

func TestRouterObserverOwnsItsNodeLocalSide(t *testing.T) {
	c := routerCache(t, routerNode, routerPod(), pod("backend", "10.128.2.53"))
	for name, test := range map[string]struct {
		source, destination string
		routerIsSource      bool
	}{
		"management port to backend":           {"10.131.0.2", "10.128.2.53", true},
		"canonical order puts router second":   {"10.128.2.53", "10.131.0.2", false},
		"IPv4-mapped local address":            {"::ffff:10.131.0.2", "10.128.2.53", true},
		"external client reaches the node IP":  {"192.0.2.10", "192.0.2.14", false},
		"masquerade address to the API server": {"169.254.0.2", "172.30.0.1", true},
	} {
		t.Run(name, func(t *testing.T) {
			o := routerObservation(test.source, test.destination)
			c.Enrich(&o)
			router, other := o.SourcePod, o.DestinationPod
			if !test.routerIsSource {
				router, other = other, router
			}
			if router == nil || router.UID != "router" || router.Namespace != "openshift-ingress" || router.Role != flow.RoleIngressController {
				t.Fatalf("router side not attributed: source=%+v destination=%+v", o.SourcePod, o.DestinationPod)
			}
			if router == o.ObserverPod {
				t.Fatal("attributed endpoint must not alias the observer identity")
			}
			if o.ObserverPod == nil || o.ObserverPod.Role != flow.RoleIngressController {
				t.Fatalf("observer role missing: %+v", o.ObserverPod)
			}
			if other != nil && other.UID == "router" {
				t.Fatalf("both sides attributed to the router: %+v", o)
			}
		})
	}
}

func TestRouterObserverLeavesUnprovenSidesUnknown(t *testing.T) {
	plainHost := routerPod()
	plainHost.Name, plainHost.UID = "node-exporter", "node-exporter"
	plainHost.Labels = map[string]string{"app": "node-exporter"}
	plainHost.Status.ContainerStatuses = []core.ContainerStatus{{ContainerID: "cri-o://exporter-container"}}
	podNetworkRouter := routerPod()
	podNetworkRouter.Name, podNetworkRouter.UID = "router-private", "router-private"
	podNetworkRouter.Spec.HostNetwork = false
	podNetworkRouter.Status.PodIP = "10.131.0.77"
	podNetworkRouter.Status.ContainerStatuses = []core.ContainerStatus{{ContainerID: "cri-o://private-container"}}
	c := routerCache(t, routerNode, routerPod(), plainHost, podNetworkRouter, pod("backend", "10.128.2.53"))
	for name, test := range map[string]struct {
		container, source, destination string
	}{
		"loopback":                         {"router-container", "127.0.0.1", "127.0.0.1"},
		"IPv6 loopback":                    {"router-container", "::1", "::1"},
		"loopback alias":                   {"router-container", "127.0.0.1", "127.0.0.2"},
		"both sides are node-local":        {"router-container", "192.0.2.14", "10.131.0.2"},
		"neither side is node-local":       {"router-container", "10.128.2.2", "10.128.2.53"},
		"unparseable address":              {"router-container", "not-an-address", "10.128.2.53"},
		"host-network Pod is not a router": {"exporter-container", "10.131.0.2", "10.128.2.53"},
		"no observer container":            {"", "10.131.0.2", "10.128.2.53"},
	} {
		t.Run(name, func(t *testing.T) {
			o := routerObservation(test.source, test.destination)
			o.Process.ContainerID = test.container
			c.Enrich(&o)
			for _, p := range []*flow.Pod{o.SourcePod, o.DestinationPod} {
				if p != nil && p.UID != "backend" {
					t.Fatalf("unproven side attributed: source=%+v destination=%+v", o.SourcePod, o.DestinationPod)
				}
			}
			if test.container != "router-container" && o.ObserverPod != nil && o.ObserverPod.Role != "" {
				t.Fatalf("non-router observer marked as ingress controller: %+v", o.ObserverPod)
			}
		})
	}
	t.Run("pod-network router keeps its Pod IP identity", func(t *testing.T) {
		o := routerObservation("10.131.0.77", "10.128.2.53")
		o.Process.ContainerID = "private-container"
		c.Enrich(&o)
		if o.SourcePod == nil || o.SourcePod.UID != "router-private" || o.SourcePod.Role != "" || o.ObserverPod.Role != "" {
			t.Fatalf("pod-network router must resolve by IP only: source=%+v observer=%+v", o.SourcePod, o.ObserverPod)
		}
	})
}

// A node-local raw address that conntrack translated is a NAT-ed remote (for
// example the router calling a NodePort on its own node), not the local socket.
func TestRouterObserverTreatsTranslatedLocalAddressAsRemote(t *testing.T) {
	c := routerCache(t, routerNode, routerPod(), pod("backend", "10.128.2.53"))
	o := routerObservation("192.0.2.14", "192.0.2.14")
	o.DestinationResolved = &flow.ResolvedEndpoint{Address: "10.128.2.53", Port: 8080, Via: "conntrack"}
	c.Enrich(&o)
	if o.SourcePod == nil || o.SourcePod.UID != "router" {
		t.Fatalf("local socket side not attributed: %+v", o.SourcePod)
	}
	if o.DestinationPod == nil || o.DestinationPod.UID != "backend" {
		t.Fatalf("translated destination must resolve to the backend: %+v", o.DestinationPod)
	}
}

// A TCP state change runs in softirq: its PID is whichever process the CPU
// interrupted, so a router observer there proves nothing about the socket.
func TestRouterObserverIgnoresStateChangeEvents(t *testing.T) {
	c := routerCache(t, routerNode, routerPod(), pod("backend", "10.128.2.53"))
	for _, direction := range []string{"egress", "ingress", "unknown", ""} {
		o := routerObservation("10.131.0.2", "10.128.2.53")
		o.Flow.Direction = direction
		c.Enrich(&o)
		if o.SourcePod != nil || (o.ObserverPod != nil && o.ObserverPod.Role != "") {
			t.Errorf("direction %q: state change attributed: source=%+v observer=%+v", direction, o.SourcePod, o.ObserverPod)
		}
	}
}

// The IP index is the stronger proof: an address it resolved is never replaced.
func TestRouterObserverKeepsAnIdentityTheIPIndexResolved(t *testing.T) {
	local := localSet{"10.131.0.2": true}
	c := routerCache(t, local, routerPod(), pod("indexed", "10.131.0.2"), pod("backend", "10.128.2.53"))
	o := routerObservation("10.131.0.2", "10.128.2.53")
	c.Enrich(&o)
	if o.SourcePod == nil || o.SourcePod.UID != "indexed" {
		t.Fatalf("IP-resolved identity replaced by the observer: %+v", o.SourcePod)
	}
}

func TestRouterObserverCarriesWorkloadIdentity(t *testing.T) {
	router := routerPod()
	router.CreationTimestamp = meta.NewTime(time.Unix(10, 0))
	router.OwnerReferences = []meta.OwnerReference{controller("apps/v1", "DaemonSet", "router-default", "router-daemonset")}
	c := routerCache(t, routerNode, router, pod("backend", "10.128.2.53"))
	c.workloads = newWorkloadCache()
	c.workloads.observe("Pod", router, time.Unix(20, 0))
	o := routerObservation("10.131.0.2", "10.128.2.53")
	c.Enrich(&o)
	if o.SourcePod == nil || o.SourcePod.WorkloadKind != "DaemonSet" || o.SourcePod.WorkloadName != "router-default" || o.SourcePod.WorkloadUID != "router-daemonset" {
		t.Fatalf("attributed endpoint lost the router Workload: %+v", o.SourcePod)
	}
}
