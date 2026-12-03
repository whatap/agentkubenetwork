package tagcount

import (
	"strings"
	"testing"

	"github.com/whatap/agentkubenetwork/internal/flow"
	"github.com/whatap/agentkubenetwork/internal/l7"
)

func routerHTTP() l7.Transaction {
	tx := eventHTTP()
	tx.Host = "shop.apps.example.com"
	tx.SourcePod = &flow.Pod{UID: "router-uid", Namespace: "openshift-ingress", Name: "router-default-1", Role: flow.RoleIngressController}
	tx.ObserverPod = &flow.Pod{UID: "router-uid", Namespace: "openshift-ingress", Name: "router-default-1", Role: flow.RoleIngressController}
	tx.DestinationPod = &flow.Pod{UID: "backend-uid", Namespace: "shop", Name: "backend-1"}
	return tx
}

func TestPackForL7CarriesHostOfRouterRequests(t *testing.T) {
	tx := routerHTTP()
	p, err := PackForL7(tx, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tags := map[string]string{"schema": l7.SchemaVersion, "observer_node": "node-a", "protocol": "http1",
		"source": "kernel_plaintext", "src_addr": "10.0.0.1", "dst_addr": "2001:db8::2",
		"http_method": "GET", "latency_boundary": l7.BoundaryResponseStatus,
		"http_host":   "shop.apps.example.com",
		"src_pod_uid": "router-uid", "src_pod_namespace": "openshift-ingress", "src_pod_name": "router-default-1",
		"dst_pod_uid": "backend-uid", "dst_pod_namespace": "shop", "dst_pod_name": "backend-1",
		"observer_pod_uid": "router-uid", "observer_pod_namespace": "openshift-ingress", "observer_pod_name": "router-default-1"}
	data := map[string]int64{"src_port": 41000, "dst_port": 8080, "observed_at_ms": tx.ObservedAt.UnixMilli(),
		"http_status": 200, "latency_us": 731, "transaction_count": 1}
	assertEventMaps(t, p, tags, data)
	assertEventMaps(t, eventRoundTrip(t, p), tags, data)

	other := routerHTTP()
	other.Host = "other.apps.example.com"
	q, err := PackForL7(other, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if p.Tags.GetString("record_id") == q.Tags.GetString("record_id") {
		t.Fatal("requests for different hosts share a record_id")
	}
}

func TestPackForL7OmitsHostUnlessTheClientIsARouter(t *testing.T) {
	for name, change := range map[string]func(*l7.Transaction){
		"unknown client":        func(tx *l7.Transaction) { tx.SourcePod = nil },
		"ordinary client Pod":   func(tx *l7.Transaction) { tx.SourcePod.Role = "" },
		"router is the server":  func(tx *l7.Transaction) { tx.SourcePod, tx.DestinationPod = tx.DestinationPod, tx.SourcePod },
		"router without a UID":  func(tx *l7.Transaction) { tx.SourcePod.UID = "" },
		"no host was captured":  func(tx *l7.Transaction) { tx.Host = "" },
		"only observer is role": func(tx *l7.Transaction) { tx.SourcePod = &flow.Pod{UID: "app", Namespace: "shop", Name: "app-1"} },
	} {
		tx := routerHTTP()
		change(&tx)
		p, err := PackForL7(tx, 1, 1)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.Tags.ContainsKey("http_host") {
			t.Errorf("%s: http_host exported as %q", name, p.Tags.GetString("http_host"))
		}
	}
}

func TestPackForL7RejectsHostThatIsNotANormalizedName(t *testing.T) {
	for _, host := range []string{"Sn-Target.Apps", "shop.example:8080", "shop example", "shop..example", "shop.example.", "[2001:db8::1]", strings.Repeat("a", 254), "shop/evil", "한글.example"} {
		tx := routerHTTP()
		tx.Host = host
		if _, err := PackForL7(tx, 1, 1); err == nil {
			t.Errorf("host %q accepted", host)
		}
	}
}
