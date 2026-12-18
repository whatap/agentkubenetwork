package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/whatap/agentkubenetwork/internal/app"
	"github.com/whatap/agentkubenetwork/internal/collector"
	"github.com/whatap/agentkubenetwork/internal/tagcount"
	"github.com/whatap/agentkubenetwork/internal/topology"
	xio "github.com/whatap/golib/io"
	"github.com/whatap/golib/util/hexa32"
)

func setTagCountTestConfig(t *testing.T) *net.TCPListener {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	out := xio.NewDataOutputX()
	out.WriteDecimal(123)
	out.WriteBlob([]byte("0123456789abcdef"))
	data := out.ToByteArray()
	data = append(data, make([]byte, (8-len(data)%8)%8)...)
	in := xio.NewDataInputX(data)
	var tokens []string
	for i := 0; i < len(data); i += 8 {
		tokens = append(tokens, hexa32.ToString32(in.ReadLong()))
	}
	t.Setenv("WHATAP_ACCESSKEY", strings.Join(tokens, "-"))
	t.Setenv("WHATAP_LICENSE", strings.Join(tokens, "-"))
	t.Setenv("WHATAP_SERVER_HOST", "127.0.0.1")
	t.Setenv("WHATAP_SERVER_PORT", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	t.Setenv("WHATAP_OBJECT_NAME", "kube-network-node")
	return listener
}

func TestCLIRejectsInvalidTagCountOptionsBeforeAttaching(t *testing.T) {
	setTagCountTestConfig(t)
	for _, args := range [][]string{
		{"-export=other"},
		{"-export=tagcount", "-source=stdin"},
		{"-export=tagcount", "-source=ebpf", "-output-mode=raw"},
		{"-export=tagcount", "-source=ebpf", "-output-mode=windows", "-window=61s"},
		{"-export=tagcount", "-source=ebpf", "-output-mode=windows", "-window=1500us"},
		{"-export=tagcount", "-source=ebpf", "-output-mode=windows", "-tagcount-queue=0"},
		{"-export=tagcount", "-source=ebpf", "-output-mode=windows", "-tagcount-queue=16385"},
		{"-export=tagcount", "-source=ebpf", "-output-mode=windows", "-tagcount-timeout=0"},
		{"-export=tagcount", "-source=ebpf", "-output-mode=windows", "-tagcount-drain-timeout=0"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			opened := false
			err := runArgs(append([]string{"-pod-identity=false"}, args...), strings.NewReader(""), io.Discard, func(collector.OpenOptions) (collector.EventReader, error) {
				opened = true
				return nil, io.ErrUnexpectedEOF
			})
			if err == nil || opened {
				t.Fatalf("invalid export settings reached attach: err=%v opened=%v", err, opened)
			}
		})
	}
}

func TestCLITagCountKeyErrorsAreRedactedBeforeAttach(t *testing.T) {
	setTagCountTestConfig(t)
	const secret = "SECRET-must-not-appear-in-error"
	t.Setenv("WHATAP_ACCESSKEY", secret)
	t.Setenv("WHATAP_LICENSE", secret)
	opened := false
	err := runArgs([]string{"-source=ebpf", "-pod-identity=false", "-output-mode=windows", "-export=tagcount"}, strings.NewReader(""), io.Discard, func(collector.OpenOptions) (collector.EventReader, error) {
		opened = true
		return nil, io.ErrUnexpectedEOF
	})
	if err == nil || opened || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe key validation: err=%v opened=%v", err, opened)
	}
}

func TestTagCountRunClosesAndReportsWhenBPFOpenFails(t *testing.T) {
	setTagCountTestConfig(t)
	var summary bytes.Buffer
	config := bpfRunConfig{NodeName: "node", Events: app.EventOptions{OutputMode: "windows", WindowSize: 5 * time.Second}}
	err := runTagCount(context.Background(), io.Discard, &summary, func(collector.OpenOptions) (collector.EventReader, error) {
		return nil, io.ErrUnexpectedEOF
	}, config, tagcountRunOptions{QueueCapacity: 4, Timeout: time.Second, DrainTimeout: time.Second})
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("BPF open error lost: %v", err)
	}
	var got tagcount.Summary
	if err := json.Unmarshal(summary.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Stage != "tcp_write" || got.Written != 0 || got.Pending != 0 || got.Queued != 0 {
		t.Fatalf("invented delivery after attach failure: %+v", got)
	}
}

func TestTagCountInvalidPipelineSendsNoHeartbeat(t *testing.T) {
	collected := startCLITestCollector(t, setTagCountTestConfig(t))
	var summary bytes.Buffer
	reader := &cliEventReader{}
	config := bpfRunConfig{NodeName: "node", Events: app.EventOptions{
		OutputMode: "windows", WindowSize: 5 * time.Second,
		Topology: &topology.Config{WindowSize: time.Minute, MaxEntries: 4096},
	}}
	err := runTagCount(t.Context(), io.Discard, &summary, func(collector.OpenOptions) (collector.EventReader, error) {
		return reader, nil
	}, config, tagcountRunOptions{QueueCapacity: 1, Timeout: time.Second, DrainTimeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "export queue is too small") || reader.read || !reader.closed {
		t.Fatalf("expected pipeline rejection after attach and before first read: err=%v read=%v closed=%v", err, reader.read, reader.closed)
	}
	var got tagcount.Summary
	if err := json.Unmarshal(summary.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if packets := collected(); len(packets) != 0 || got.Queued != 0 || got.Written != 0 {
		t.Fatalf("failed startup advertised a heartbeat: packets=%d queued=%d written=%d", len(packets), got.Queued, got.Written)
	}
}

func TestTagCountCancellationDuringAttachSendsNoHeartbeat(t *testing.T) {
	collected := startCLITestCollector(t, setTagCountTestConfig(t))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader := &noEventReader{}
	config := bpfRunConfig{NodeName: "node", Events: app.EventOptions{OutputMode: "windows", WindowSize: 5 * time.Second}}
	var summary bytes.Buffer
	err := runTagCount(ctx, io.Discard, &summary, func(collector.OpenOptions) (collector.EventReader, error) {
		cancel()
		return reader, nil
	}, config, tagcountRunOptions{QueueCapacity: 4, Timeout: time.Second, DrainTimeout: time.Second})
	if err != nil || !reader.closed {
		t.Fatalf("cancelled attach: err=%v closed=%v", err, reader.closed)
	}
	var got tagcount.Summary
	if err := json.Unmarshal(summary.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if packets := collected(); len(packets) != 0 || got.Queued != 0 || got.Written != 0 {
		t.Fatalf("cancelled attach advertised a heartbeat: packets=%d queued=%d written=%d", len(packets), got.Queued, got.Written)
	}
}

// Exercise the sender and exporter together. With no events, a rejection
// of the initial heartbeat must stop the live capture, not wait for shutdown.
func TestTagCountRejectionStopsRunWithoutRetry(t *testing.T) {
	listener := setTagCountTestConfig(t)
	if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reject := func() error {
		conn, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		header, _, err := readCLITestFrame(conn)
		if err != nil {
			return err
		}
		if header[1] != 0xff {
			return errors.New("expected a key request")
		}
		header[1] = 0 // Collector rejection. No data frame may follow.
		if _, err := conn.Write(header); err != nil {
			return err
		}
		var b [1]byte
		if n, err := conn.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
			return errors.New("expected disconnect after rejection")
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- reject() }()
	reader := &tagcountSampleReader{read: true, stop: make(chan struct{})}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	var summary bytes.Buffer
	config := bpfRunConfig{NodeName: "node", Events: app.EventOptions{OutputMode: "windows", WindowSize: 5 * time.Second}}
	err := runTagCount(ctx, io.Discard, &summary, func(collector.OpenOptions) (collector.EventReader, error) {
		return reader, nil
	}, config, tagcountRunOptions{QueueCapacity: 4, Timeout: time.Second, DrainTimeout: time.Second})
	if serverErr := <-done; serverErr != nil {
		t.Fatal(serverErr)
	}
	var got struct {
		tagcount.Summary
		RunFailed bool `json:"run_failed"`
	}
	if err := json.Unmarshal(summary.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil || err == nil || errors.Is(err, tagcount.ErrDrainTimeout) || !got.RunFailed ||
		got.Queued != 1 || got.Failed != 1 || got.Retries != 0 || got.Written != 0 || got.Pending != 0 {
		t.Fatalf("rejection did not stop capture without retry: err=%v summary=%+v", err, got)
	}
}

// Partial windows never reach the backend; the only record is the heartbeat
// sent after successful startup.
func TestTagCountRunSendsOnlyTheHeartbeatForPartialWindows(t *testing.T) {
	collected := startCLITestCollector(t, setTagCountTestConfig(t))
	var output, summary bytes.Buffer
	reader := &cliEventReader{}
	config := bpfRunConfig{NodeName: "node", Events: app.EventOptions{OutputMode: "windows", WindowSize: 5 * time.Second, AllowedLateness: time.Second}}
	err := runTagCount(context.Background(), &output, &summary, func(collector.OpenOptions) (collector.EventReader, error) {
		return reader, nil
	}, config, tagcountRunOptions{QueueCapacity: 4, Timeout: time.Second, DrainTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var got tagcount.Summary
	if err := json.Unmarshal(summary.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.SkippedPartial != 1 || got.Written != 1 || got.Queued != 1 || got.Failed != 0 || !reader.closed {
		t.Fatalf("partial-only run: %+v closed=%v", got, reader.closed)
	}
	if !strings.Contains(output.String(), `"partial":true`) {
		t.Fatal("partial window disappeared from diagnostic JSONL")
	}
	packets := collected()
	if len(packets) != 1 || packets[0].Category != tagcount.AgentCategory {
		t.Fatalf("partial-only run sent %d records, want only the heartbeat", len(packets))
	}
}

func TestCLIDefaultDoesNotEnableTagCountFromEnvironment(t *testing.T) {
	t.Setenv("WHATAP_ACCESSKEY", "invalid-should-not-be-read")
	reader := &cliEventReader{}
	err := runArgs([]string{"-source=ebpf", "-pod-identity=false", "-conntrack=false", "-process=false"}, strings.NewReader(""), io.Discard, func(collector.OpenOptions) (collector.EventReader, error) {
		return reader, nil
	})
	if err != nil || !reader.closed {
		t.Fatalf("default behavior changed: %v", err)
	}
}
