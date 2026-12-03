package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whatap/agentkubenetwork/internal/collector"
	"github.com/whatap/agentkubenetwork/internal/flow"
	"github.com/whatap/agentkubenetwork/internal/podidentity"
)

func runRouterObserverArgs(t *testing.T, args ...string) (err error, opened bool) {
	t.Helper()
	open := func(collector.OpenOptions) (collector.EventReader, error) {
		opened = true
		return nil, io.ErrUnexpectedEOF
	}
	return runArgs(args, bytes.NewReader(nil), io.Discard, open), opened
}

func TestRouterObserverNeedsLivePodIdentity(t *testing.T) {
	for name, args := range map[string][]string{
		"pod identity off": {"-source=ebpf", "-pod-identity=false", "-attribute-router-observer"},
		"stdin batch":      {"-attribute-router-observer"},
	} {
		err, opened := runRouterObserverArgs(t, args...)
		if err == nil || opened || !strings.Contains(err.Error(), "-attribute-router-observer requires") {
			t.Errorf("%s: err=%v opened=%v", name, err, opened)
		}
	}
}

func TestRouterObserverEnvironmentFollowsTheFlagContract(t *testing.T) {
	t.Setenv("WHATAP_ATTRIBUTE_ROUTER_OBSERVER", "true")
	err, opened := runRouterObserverArgs(t, "-source=ebpf", "-pod-identity=false")
	if err == nil || opened || !strings.Contains(err.Error(), "-attribute-router-observer requires") {
		t.Fatalf("environment opt-in ignored: err=%v opened=%v", err, opened)
	}
	// An explicit flag wins over the environment: this run reaches the reader.
	err, opened = runRouterObserverArgs(t, "-source=ebpf", "-pod-identity=false", "-attribute-router-observer=false")
	if !opened {
		t.Fatalf("explicit opt-out lost to the environment: %v", err)
	}
	t.Setenv("WHATAP_ATTRIBUTE_ROUTER_OBSERVER", "secret-not-a-bool")
	err, opened = runRouterObserverArgs(t, "-source=ebpf", "-pod-identity=false")
	if err == nil || opened || strings.Contains(err.Error(), "secret-not-a-bool") || !strings.Contains(err.Error(), "WHATAP_ATTRIBUTE_ROUTER_OBSERVER") {
		t.Fatalf("invalid environment value: err=%v opened=%v", err, opened)
	}
}

func TestRouterObserverIsOffUnlessRequested(t *testing.T) {
	t.Setenv("WHATAP_ATTRIBUTE_ROUTER_OBSERVER", "")
	if err, _ := runRouterObserverArgs(t, "-source=ebpf", "-pod-identity=false"); err == nil || !strings.Contains(err.Error(), "WHATAP_ATTRIBUTE_ROUTER_OBSERVER") {
		t.Fatalf("an empty value is not a boolean: %v", err)
	}
}

const routerContainerID = "9a8b7c6d5e4f30219a8b7c6d5e4f30219a8b7c6d5e4f30219a8b7c6d5e4f3021"

type fixedAddresses map[netip.Addr]bool

func (f fixedAddresses) Contains(a netip.Addr) bool { return f[a] }

// routerReader reports one TCP sample the router process took on its connection
// to a backend: OVN management-port address 10.131.0.2 -> Pod 10.128.2.53:8080.
type routerReader struct{ read bool }

func (r *routerReader) Read() (collector.Event, error) {
	if r.read {
		return collector.Event{}, io.EOF
	}
	r.read = true
	return collector.Event{Kind: collector.EventKindTCPSample, PID: 4242, TimestampNS: 123, Family: collector.AddressFamilyIPv4, Protocol: collector.ProtocolTCP,
		SRTTMicros: 300, SourcePort: 41000, DestinationPort: 8080,
		SourceAddress: [16]byte{10, 131, 0, 2}, DestinationAddress: [16]byte{10, 128, 2, 53}}, nil
}
func (r *routerReader) Close() error { return nil }

// lastRouterOpenOptions holds what runRouterCapture's run asked the kernel for.
var lastRouterOpenOptions collector.OpenOptions

func runRouterCapture(t *testing.T, addresses func(context.Context) (podidentity.LocalAddresses, func(), error), extra ...string) (flow.Observation, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("watch") == "true" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		io.WriteString(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[`+
			`{"metadata":{"name":"router-default-1","namespace":"openshift-ingress","uid":"router-uid","labels":{"ingresscontroller.operator.openshift.io/deployment-ingresscontroller":"default"}},`+
			`"spec":{"hostNetwork":true},"status":{"podIP":"192.0.2.14","containerStatuses":[{"containerID":"cri-o://`+routerContainerID+`"}]}},`+
			`{"metadata":{"name":"backend-1","namespace":"shop","uid":"backend-uid"},"status":{"podIP":"10.128.2.53"}}]}`)
	}))
	defer server.Close()
	proc := t.TempDir()
	dir := filepath.Join(proc, "4242")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := "4242 (haproxy) S" + strings.Repeat(" 0", 18) + " 777" + strings.Repeat(" 0", 30) + "\n"
	for name, content := range map[string]string{"stat": stat, "cgroup": "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc.slice/crio-" + routerContainerID + ".scope\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	previous := startHostAddresses
	startHostAddresses = addresses
	defer func() { startHostAddresses = previous }()
	var output bytes.Buffer
	args := append([]string{"-source=ebpf", "-kubeconfig=" + writeCLIKubeconfig(t, server.URL), "-pod-sync-timeout=1s", "-conntrack=false", "-proc-root=" + proc}, extra...)
	if err := runArgs(args, strings.NewReader(""), &output, func(options collector.OpenOptions) (collector.EventReader, error) {
		lastRouterOpenOptions = options
		return &routerReader{}, nil
	}); err != nil {
		return flow.Observation{}, err
	}
	var o flow.Observation
	if err := json.NewDecoder(&output).Decode(&o); err != nil {
		t.Fatal(err)
	}
	return o, nil
}

func TestCLIAttributesRouterConnectionsOnlyWhenRequested(t *testing.T) {
	started, stopped := 0, 0
	local := func(context.Context) (podidentity.LocalAddresses, func(), error) {
		started++
		return fixedAddresses{netip.MustParseAddr("10.131.0.2"): true}, func() { stopped++ }, nil
	}
	o, err := runRouterCapture(t, local, "-attribute-router-observer")
	if err != nil {
		t.Fatal(err)
	}
	if o.ObserverPod == nil || o.ObserverPod.UID != "router-uid" || o.ObserverPod.Role != flow.RoleIngressController {
		t.Fatalf("router observer not identified: %+v process=%+v", o.ObserverPod, o.Process)
	}
	// A TCP sample is written in canonical order, so the router may be either side.
	router, backend := o.SourcePod, o.DestinationPod
	if o.Flow.Source.Address != "10.131.0.2" {
		router, backend = backend, router
	}
	if router == nil || router.UID != "router-uid" || router.Role != flow.RoleIngressController {
		t.Fatalf("router connection not attributed: %+v", o)
	}
	if backend == nil || backend.UID != "backend-uid" {
		t.Fatalf("backend lost: %+v", o)
	}
	if started != 1 || stopped != 1 {
		t.Fatalf("host address reader lifecycle: started=%d stopped=%d", started, stopped)
	}
	if !lastRouterOpenOptions.HTTP1RequestHeaders {
		t.Fatal("router attribution did not ask the kernel for HTTP/1 request headers")
	}

	started, stopped = 0, 0
	o, err = runRouterCapture(t, local)
	if err != nil {
		t.Fatal(err)
	}
	isRouter := func(p *flow.Pod) bool { return p != nil && p.UID == "router-uid" }
	if started != 0 || isRouter(o.SourcePod) || isRouter(o.DestinationPod) || o.ObserverPod == nil || o.ObserverPod.UID != "router-uid" || o.ObserverPod.Role != "" {
		t.Fatalf("default run changed: started=%d source=%+v observer=%+v", started, o.SourcePod, o.ObserverPod)
	}
	if lastRouterOpenOptions.HTTP1RequestHeaders {
		t.Fatal("default run asked the kernel for HTTP/1 request headers")
	}
}

func TestCLIFailsWhenHostAddressesCannotBeRead(t *testing.T) {
	failure := errors.New("no interfaces")
	_, err := runRouterCapture(t, func(context.Context) (podidentity.LocalAddresses, func(), error) { return nil, nil, failure }, "-attribute-router-observer")
	if !errors.Is(err, failure) {
		t.Fatalf("unreadable host addresses must abort startup: %v", err)
	}
}
