package l7

import (
	"strings"
	"testing"
	"time"

	"github.com/whatap/agentkubenetwork/internal/flow"
	"golang.org/x/net/http2/hpack"
)

var (
	routerEndpoint  = flow.Endpoint{Address: "192.0.2.2", Port: 41000}
	backendEndpoint = flow.Endpoint{Address: "198.51.100.53", Port: 8080}
)

func routerPodIdentity() *flow.Pod {
	return &flow.Pod{UID: "router", Namespace: "openshift-ingress", Name: "router-default-1", Role: flow.RoleIngressController}
}

// http1Host runs one request/response pair and returns the host on the transaction.
func http1Host(t *testing.T, client *flow.Pod, request string) string {
	t.Helper()
	c := NewCorrelator(Config{})
	base := Fragment{ObservedAt: time.Unix(100, 0), NodeName: "node-a", ObserverPID: 7, Source: SourceKernelPlaintext}
	req := base
	req.KernelTimestampNS, req.SourceEndpoint, req.DestinationEndpoint, req.SourcePod, req.Payload = 1_000_000, routerEndpoint, backendEndpoint, client, []byte(request)
	if out := c.Process(req); len(out) != 0 {
		t.Fatalf("request produced output: %+v", out)
	}
	res := base
	res.KernelTimestampNS, res.SourceEndpoint, res.DestinationEndpoint, res.Payload = 3_000_000, backendEndpoint, routerEndpoint, []byte("HTTP/1.1 200 OK\r\n\r\n")
	// A response-time identity must not decide whether the host is kept.
	res.DestinationPod = routerPodIdentity()
	out := c.Process(res)
	if len(out) != 1 || out[0].Transaction == nil {
		t.Fatalf("no transaction: %+v", out)
	}
	return out[0].Transaction.Host
}

func TestHTTP1HostIsKeptOnlyForRouterRequests(t *testing.T) {
	const request = "GET /orders?id=1 HTTP/1.1\r\nhost: shop.apps.example.com\r\nuser-agent: curl\r\n\r\n"
	if got := http1Host(t, routerPodIdentity(), request); got != "shop.apps.example.com" {
		t.Fatalf("router request host = %q", got)
	}
	for name, client := range map[string]*flow.Pod{
		"unknown client":  nil,
		"ordinary Pod":    {UID: "app", Namespace: "shop", Name: "app-1"},
		"other Pod role":  {UID: "app", Namespace: "shop", Name: "app-1", Role: "sidecar"},
		"router sans UID": {Namespace: "openshift-ingress", Name: "router", Role: flow.RoleIngressController},
	} {
		if got := http1Host(t, client, request); got != "" {
			t.Errorf("%s: host %q exported for a client that is not a router", name, got)
		}
	}
}

func TestHTTP1HostIsNormalizedOrDropped(t *testing.T) {
	long := strings.Repeat("a", 254)
	for name, test := range map[string]struct{ headers, want string }{
		"mixed case, port and padding":   {"HOST: \t Sn-Target.Apps.Example:8443 \r\n", "sn-target.apps.example"},
		"host after other headers":       {"accept: */*\r\nHost: shop.example\r\n", "shop.example"},
		"trailing dot":                   {"host: shop.example.\r\n", "shop.example"},
		"IPv4 literal":                   {"host: 192.0.2.14:8080\r\n", "192.0.2.14"},
		"value cut by the capture limit": {"host: sn-target.apps.exa", ""},
		"no host header":                 {"accept: */*\r\n", ""},
		"similar header name":            {"x-forwarded-host: shop.example\r\n", ""},
		"host:port inside another value": {"from: ghost:8080\r\n", ""},
		"host only in the body":          {"accept: */*\r\n\r\nhost: body.example\r\n", ""},
		"repeated host":                  {"host: a.example\r\nhost: b.example\r\n", ""},
		"empty value":                    {"host:\r\n", ""},
		"IPv6 literal":                   {"host: [2001:db8::1]:8080\r\n", ""},
		"non-numeric port":               {"host: shop.example:http\r\n", ""},
		"character outside a DNS name":   {"host: shop_example/evil\r\n", ""},
		"space inside the name":          {"host: shop example\r\n", ""},
		"empty label":                    {"host: shop..example\r\n", ""},
		"leading hyphen":                 {"host: -shop.example\r\n", ""},
		"longer than a DNS name":         {"host: " + long + "\r\n", ""},
	} {
		if got := http1Host(t, routerPodIdentity(), "GET / HTTP/1.1\r\n"+test.headers); got != test.want {
			t.Errorf("%s: host = %q; want %q", name, got, test.want)
		}
	}
}

func TestHTTP2AuthorityIsKeptOnlyForRouterRequests(t *testing.T) {
	for name, test := range map[string]struct {
		client *flow.Pod
		want   string
	}{
		"router":       {routerPodIdentity(), "sn-target.apps.example"},
		"ordinary Pod": {&flow.Pod{UID: "app", Namespace: "shop", Name: "app-1"}, ""},
	} {
		c := NewCorrelator(Config{})
		request := Fragment{ObservedAt: time.Unix(100, 0), KernelTimestampNS: 1_000_000, NodeName: "node-a", ObserverPID: 7, Source: SourceKernelPlaintext,
			SourceEndpoint: routerEndpoint, DestinationEndpoint: backendEndpoint, SourcePod: test.client}
		request.Payload = append([]byte(http2ClientPreface), http2TestHeadersFrame(t, newHPACKTestEncoder(t), 1,
			hpack.HeaderField{Name: ":method", Value: "GET"}, hpack.HeaderField{Name: ":path", Value: "/"},
			hpack.HeaderField{Name: ":authority", Value: "Sn-Target.Apps.Example:443"})...)
		if out := c.Process(request); len(out) != 0 {
			t.Fatalf("%s: request produced output: %+v", name, out)
		}
		response := request
		response.KernelTimestampNS, response.SourceEndpoint, response.DestinationEndpoint, response.SourcePod = 3_000_000, backendEndpoint, routerEndpoint, nil
		response.Payload = http2TestHeadersFrame(t, newHPACKTestEncoder(t), 1, hpack.HeaderField{Name: ":status", Value: "200"})
		out := c.Process(response)
		if len(out) != 1 || out[0].Transaction == nil {
			t.Fatalf("%s: no transaction: %+v", name, out)
		}
		if got := out[0].Transaction.Host; got != test.want {
			t.Errorf("%s: host = %q; want %q", name, got, test.want)
		}
	}
}
