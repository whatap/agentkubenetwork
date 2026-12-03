package flow

import "cmp"

// RoleIngressController marks a host-network ingress router Pod. It is set
// only while router-observer attribution is enabled (docs/pod-identity.md).
const RoleIngressController = "ingress-controller"

// Pod is a cache-derived Kubernetes identity, never an IP-based surrogate UID.
type Pod struct {
	UID          string `json:"uid"`
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	WorkloadUID  string `json:"workload_uid,omitempty"`
	WorkloadName string `json:"workload_name,omitempty"`
	WorkloadKind string `json:"workload_kind,omitempty"`
	Role         string `json:"role,omitempty"`
}

func comparePod(a, b *Pod) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}
	return cmp.Or(cmp.Compare(a.UID, b.UID), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}
