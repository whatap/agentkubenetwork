# Default-on Pod UID enrichment

Live `-source=ebpf` enables Pod UID enrichment by default for L4, HTTP/1,
HTTP/2 and DNS. Use `-pod-identity=false` for an explicitly unenriched capture.
The default stdin batch path does not contact Kubernetes. Coverage records and
the optional Java bridge do not gain Pod enrichment from this feature.
It works with live raw/windows/both output and direct TagCount export.

## Configuration and lifecycle

- Without `-kubeconfig`, use only Kubernetes in-cluster configuration. There is
  no implicit `$HOME/.kube/config` lookup.
- `-kubeconfig=/path/to/config` explicitly selects a trusted kubeconfig for live
  capture and cannot be combined with `-pod-identity=false`. Kubeconfig exec authentication can execute programs;
  use only administrator-approved configuration.
- `-pod-sync-timeout=10s` must be positive. Initial LIST synchronization must
  succeed before opening the eBPF reader; configuration/RBAC/sync failures abort
  startup. The same duration bounds waiting for informer shutdown.
- One cluster-wide, Pod-only SharedIndexInformer performs LIST then WATCH using
  Kubernetes resource versions. client-go owns reconnect/relist behavior. There
  are no per-observation API requests and no periodic full inventory export.
- Process cancellation stops the watch; cancelled or unsynced caches do not
  attribute observations. A synchronized cache is current state, not a freshness
  guarantee while the API is unreachable; there is no historical cache or
  watch-disconnection TTL in this version.

## Attribution contract

L4/HTTP `sourcePod`, `destinationPod`, and `observerPod` contain `uid`,
`namespace`, and `name`. DNS uses `clientPod`, `serverPod`, and `observerPod`.
Unknown identities are omitted, never synthesized from IPs or names.

Canonical source/destination use NAT-resolved endpoint addresses when available,
otherwise the normalized raw endpoint address. PodIP and all PodIPs are indexed,
including normalized IPv6 and IPv4-mapped addresses. A unique normalized runtime
container ID from regular, init, or ephemeral container status identifies the
**observer**, which must never be assumed to be the canonical source.

Ambiguous matches, missing UIDs, unsynced/stopped caches, and observations older
than the matched Pod's known creation time remain unknown. Host-network IPs
cannot safely identify endpoints; a unique container ID may still identify a
host-network observer. The cache does not reconstruct deleted Pods or historical
IP ownership. Resource churn/API delay can leave attribution unknown or stale;
this is not a historical identity database.

L4 UID identity is attached before window aggregation. Different or unknown Pod
identities do not merge in the same flow/time bucket. HTTP and DNS snapshot Pod
identity with the request/query fragment, before correlation. A later response,
Pod replacement, expiry or capture shutdown must not replace that snapshot;
unknown request identity is not backfilled from a later response. An unmatched
DNS response retains only its own observed, direction-normalized identity.

Malformed DNS packets with a complete header use its query/response bit to
normalize endpoint and Pod direction together. Without a complete header,
client/server Pod and resolved attribution are omitted. The original endpoint
order remains only as a parse-error diagnostic tuple; observer identity is
independent and is retained. Such tuples are not verified client/server edges.

JSONL and direct TagCount preserve the same identities. L4/HTTP use
`src_pod_uid`, `dst_pod_uid`, `observer_pod_uid`; DNS uses `client_pod_uid`,
`server_pod_uid`, `observer_pod_uid`. Each has corresponding `_pod_namespace`
and `_pod_name` tags when known. These are persisted fields, not an offline join.
Old stored records are not rewritten. Backend readback of a newly deployed image
and Service/Workload aggregation remain separate acceptance gates.

## Host-network router attribution (opt-in)

An OpenShift router that runs with `hostNetwork` connects to its backends from a
node address, for example the OVN management-port address. The IP index never
resolves a host-network address, so by default those connections show an
unknown endpoint next to the backend Pod.

`-attribute-router-observer` (or `WHATAP_ATTRIBUTE_ROUTER_OBSERVER=true`; an
explicit flag wins) names the router Pod as that endpoint. It is off by default
and needs `-source=ebpf` with Pod identity. Output is unchanged without it.

- It applies only when the observer, found by container ID, is a `hostNetwork`
  Pod with the label `ingresscontroller.operator.openshift.io/deployment-ingresscontroller`.
  Other host-network Pods and host processes without a container stay unknown.
- The socket side whose raw address is assigned to this node is the router.
  Loopback never qualifies. A node-local raw address that conntrack translated
  is a NAT-ed remote and does not qualify either.
- Exactly one side must qualify. With none, or with both, nothing is attributed.
  An identity the IP index resolved is never replaced.
- Only observations whose PID is the socket owner qualify: TCP samples
  (`connection`) and HTTP/DNS records. TCP state changes (`egress`, `ingress`)
  usually run in softirq and record whichever process the CPU interrupted, so
  they are never attributed, even when that process is the router.
- The agent reads its own network namespace's interface addresses at startup
  and every 30 seconds. It must run with `hostNetwork` for these to be the
  node's addresses; otherwise nothing matches and nothing is attributed. A
  failed read empties the set until the next successful read. An unreadable
  namespace at startup aborts startup.
- The attributed endpoint is a copy of the observer identity, including its
  Workload when the topology summary is on. Both carry `role: ingress-controller`
  in JSONL. TagCount Pod tags stay `uid`, `namespace` and `name`.
- HTTP records of such a router name it as the client, so requests a Route
  forwarded can be counted and timed per backend Workload. They also carry the
  request host (`host` in JSONL, `http_host` in TagCount): the HTTP/1 `Host`
  header or HTTP/2 `:authority`, which names the Route or Ingress the request
  came through. A host is kept only when the client is the router.
- To read that header, the option makes the kernel keep the first 256 bytes of
  every HTTP/1 request (request line and leading headers) instead of only the
  request line. Responses are unchanged. Userspace takes the request line and
  `Host` from those bytes; nothing else in them is kept or written. Without the
  option the capture is as before.

Verified on OKD 4.17 (kernel 5.14.0-554.el9), worker01, 2026-12-03: 120 HTTPS
requests through an edge Route gave 120 HTTP records and 120 TCP samples from
`haproxy` with the router as the client. None of the 120 connect events (whose
recorded process was the agent, prometheus, kubelet, ovnkube or none) was
attributed, and no attributed side lacked a node-local address. With the
request host capture (same node, same day), all 120 router requests carried the
Route host, the 79 requests another Pod sent straight to the backend carried
none, and the JSONL held no other header.

What it does not cover:

- A backend on a node also running the agent still reports its own server-side
  row, where the peer is the router node's address. That row stays unresolved,
  so the same request can appear as `router -> backend` and `node address -> backend`.
- Routers on nodes without the agent are not attributed.
- Only the OpenShift router label is recognised. Other host-network ingress
  controllers are not.
- A connection that carries no data during capture yields no TCP sample, so it
  is not attributed.
- A host beyond the first 256 request bytes, cut by that limit, repeated or
  malformed is omitted; the request is still recorded without it.
- Routes that share a host and differ only by path are not told apart by the
  host. Passthrough and re-encrypt Routes reach the backend over TLS, which the
  kernel capture does not read, so their requests carry no host.

## Least-privilege RBAC example (not applied)

The informer needs only core API Pod `list` and `watch` across namespaces. It does
not need Secrets, Nodes, Services, writes, or per-Pod `get`. Bind this example
role to the actual agent service account through the deployment's existing RBAC
management; do not apply it without deployment approval.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: whatap-network-pod-identity
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["list", "watch"]
```

No deployment manifests or live RBAC were changed. Local tests use only
`httptest` API servers and temporary fixture kubeconfigs; they verify initial
LIST, resourceVersion WATCH continuity, MODIFIED indexing, cancellation, bounded
sync timeout, default-on/explicit opt-out behavior, request-time identity
preservation and UID propagation into JSONL/TagCount. The agent service account
still needs a mounted token (or explicit trusted kubeconfig) and these existing
read permissions; the binary never grants itself RBAC.
