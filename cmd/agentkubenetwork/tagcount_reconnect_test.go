package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/whatap/agentkubenetwork/internal/flow"
	"github.com/whatap/agentkubenetwork/internal/tagcount"
	"github.com/whatap/agentkubenetwork/internal/whatap"
	xio "github.com/whatap/golib/io"
	"github.com/whatap/golib/lang/pack"
	"github.com/whatap/golib/util/hash"
)

// serveReconnectTestSession answers one key exchange and returns the next
// TagCount pack written on the connection.
func serveReconnectTestSession(conn net.Conn) (*pack.TagCountPack, error) {
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	header, body, err := readCLITestFrame(conn)
	if err != nil {
		return nil, err
	}
	plain, err := cliTestCipher(body, []byte("0123456789abcdef"), false)
	if err != nil {
		return nil, err
	}
	if hello := xio.NewDataInputX(plain); hello.ReadText() != "hello" || hello.ReadText() != "kube-network-node" {
		return nil, errors.New("unexpected authentication hello")
	}
	sessionKey := []byte("fedcba9876543210")
	reply := xio.NewDataOutputX()
	reply.WriteInt(31337)
	reply.WriteBlob(sessionKey)
	reply.WriteInt(0)
	reply.WriteInt(0)
	response, err := cliTestCipher(reply.ToByteArray(), []byte("0123456789abcdef"), true)
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint32(header[18:22], uint32(len(response)))
	if _, err := conn.Write(append(header, response...)); err != nil {
		return nil, err
	}
	header, body, err = readCLITestFrame(conn)
	if err != nil {
		return nil, err
	}
	if header[1] != 2 || int32(binary.BigEndian.Uint32(header[10:14])) != hash.HashStr("kube-network-node") || binary.BigEndian.Uint32(header[14:18]) != 31337 {
		return nil, errors.New("unexpected encrypted TagCount header")
	}
	if plain, err = cliTestCipher(body, sessionKey, false); err != nil {
		return nil, err
	}
	p, ok := pack.ToPack(plain).(*pack.TagCountPack)
	if !ok {
		return nil, errors.New("collector did not receive a TagCountPack")
	}
	return p, nil
}

// A collector that goes away and comes back on the same address (a redeploy)
// must not stop the exporter: windows exported while it refuses connections
// are delivered once it listens again.
func TestTagCountExporterReconnectsAfterCollectorRestart(t *testing.T) {
	listener := setTagCountTestConfig(t)
	address := listener.Addr().(*net.TCPAddr)
	transport, err := tagcount.LoadConfig("", "node", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	client, err := whatap.NewClient(transport)
	if err != nil {
		t.Fatal(err)
	}
	exporter, err := tagcount.NewExporter(client, tagcount.ExporterConfig{NodeName: "node", QueueCapacity: 4, DrainTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exporter.Close() })
	window := func(second int) flow.Window {
		start := time.Date(2026, 12, 16, 0, 0, second, 0, time.UTC)
		return flow.Window{SchemaVersion: flow.SchemaVersion, WindowStart: start, WindowEnd: start.Add(time.Second),
			Flow: flow.FlowKey{NodeName: "node", Protocol: "tcp", Direction: "egress",
				Source: flow.Endpoint{Address: "10.0.0.1", Port: 40000}, Destination: flow.Endpoint{Address: "10.0.0.2", Port: 8080}},
			RTT: flow.Distribution{Count: 1, SumMicros: 25, MinMicros: 25, MaxMicros: 25}}
	}
	awaitRetries := func(n uint64) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); exporter.Snapshot().Retries < n; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no refused attempt: %+v", exporter.Snapshot())
			}
		}
	}
	reopen := func() *net.TCPListener {
		t.Helper()
		l, err := net.ListenTCP("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	accept := func(l *net.TCPListener) (net.Conn, *pack.TagCountPack) {
		t.Helper()
		if err := l.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		conn, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		p, err := serveReconnectTestSession(conn)
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		return conn, p
	}

	// Start with the collector down: the first window waits instead of failing.
	listener.Close()
	if err := exporter.Export(window(0)); err != nil {
		t.Fatal(err)
	}
	awaitRetries(1)
	first := reopen()
	conn, p := accept(first)
	if p.Time != window(0).WindowStart.UnixMilli() {
		t.Fatalf("first delivered window time = %d", p.Time)
	}

	// Redeploy: the collector drops the session and stops listening. Give the
	// client's reader time to see the close, so the next window is refused
	// rather than written into the dead session (that would be ambiguous).
	first.Close()
	conn.Close()
	time.Sleep(500 * time.Millisecond)
	base := exporter.Snapshot().Retries
	if err := exporter.Export(window(1)); err != nil {
		t.Fatalf("export after collector restart: %v", err)
	}
	awaitRetries(base + 1)
	if err := exporter.Export(window(2)); err != nil {
		t.Fatalf("export while collector is down: %v", err)
	}
	conn, p = accept(reopen())
	defer conn.Close()
	if p.Time != window(1).WindowStart.UnixMilli() {
		t.Fatalf("second delivered window time = %d", p.Time)
	}
	header, _, err := readCLITestFrame(conn) // window 2 reuses the new session
	if err != nil || header[1] != 2 {
		t.Fatalf("third window on reused session: %v", err)
	}
	select {
	case <-exporter.Failed():
		t.Fatalf("exporter stopped: %v", exporter.Err())
	default:
	}
	if err := exporter.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if n, err := io.Copy(io.Discard, conn); err != nil || n != 0 {
		t.Fatalf("session did not close cleanly: %d %v", n, err)
	}
	if s := exporter.Snapshot(); s.Written != 3 || s.Failed != 0 || s.Pending != 0 || s.Dropped != 0 || s.Retries < 2 {
		t.Fatalf("summary: %+v", s)
	}
}

// Periodic and final summaries share writeTagCountSummary; both must show how
// often delivery waited for a collector connection.
func TestTagCountSummaryLogIncludesRetries(t *testing.T) {
	for _, final := range []bool{false, true} {
		var out bytes.Buffer
		if err := writeTagCountSummary(&out, tagcount.Summary{Queued: 2, Written: 1, Pending: 1, Retries: 7}, final, false); err != nil {
			t.Fatal(err)
		}
		var entry map[string]any
		if err := json.Unmarshal(out.Bytes(), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["retries"] != float64(7) || entry["final"] != final {
			t.Fatalf("summary log without retries: %s", out.String())
		}
	}
}
