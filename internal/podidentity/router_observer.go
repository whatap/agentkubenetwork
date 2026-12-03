package podidentity

import (
	"net/netip"

	"github.com/whatap/agentkubenetwork/internal/flow"
	core "k8s.io/api/core/v1"
)

// processContextDirection marks observations whose PID is the socket owner.
const processContextDirection = "connection"

// IngressControllerLabel is set by the OpenShift ingress operator on every
// router Pod; its value is the IngressController name.
const IngressControllerLabel = "ingresscontroller.operator.openshift.io/deployment-ingresscontroller"

// LocalAddresses reports whether an address is currently assigned to this node.
type LocalAddresses interface{ Contains(netip.Addr) bool }

// AttributeRouterObserver opts in to naming a host-network ingress router as
// the endpoint of its own sockets. Call it before the first Enrich; nil keeps
// the default, where a host-network address never identifies an endpoint.
func (c *Cache) AttributeRouterObserver(local LocalAddresses) { c.routerLocal = local }

// A host-network router shares the node's addresses, so its connections to
// backends show a node address that the IP index must not resolve. The socket
// was observed inside the router's container, though, so the side that carries
// a node-local address is the router itself. Exactly one side must qualify:
// with none there is no proof, with both the local side is ambiguous.
//
// Only observations made in the socket owner's process context qualify: TCP
// samples (send/receive) and the L7/DNS fragments, which all carry direction
// "connection". A TCP state change (egress/ingress) usually runs in softirq,
// where the recorded PID is whatever process the CPU interrupted; on DEV it was
// the agent, prometheus, kubelet or none. Attributing such an event would hand
// another host process's connection to the router.
func (c *Cache) attributeRouterObserver(o *flow.Observation, observer *core.Pod) {
	if c.routerLocal == nil || observer == nil || o.ObserverPod == nil || !observer.Spec.HostNetwork ||
		o.Flow.Direction != processContextDirection {
		return
	}
	if _, router := observer.Labels[IngressControllerLabel]; !router {
		return
	}
	o.ObserverPod.Role = flow.RoleIngressController
	source := c.routerSocketSide(o.Flow.Source, o.SourceResolved)
	destination := c.routerSocketSide(o.Flow.Destination, o.DestinationResolved)
	if source == destination {
		return
	}
	// An address the IP index already resolved keeps that identity.
	if source && o.SourcePod == nil {
		endpoint := *o.ObserverPod
		o.SourcePod = &endpoint
	}
	if destination && o.DestinationPod == nil {
		endpoint := *o.ObserverPod
		o.DestinationPod = &endpoint
	}
}

// routerSocketSide judges the raw socket address. A raw address that conntrack
// translated to another one is a NAT-ed remote (the router calling a NodePort
// on its own node), not the local end of the socket.
func (c *Cache) routerSocketSide(raw flow.Endpoint, resolved *flow.ResolvedEndpoint) bool {
	address, err := netip.ParseAddr(raw.Address)
	if err != nil {
		return false
	}
	address = address.Unmap().WithZone("")
	if address.IsLoopback() || address.IsUnspecified() {
		return false
	}
	if resolved != nil && ipKey(resolved.Address) != address.String() {
		return false
	}
	return c.routerLocal.Contains(address)
}
