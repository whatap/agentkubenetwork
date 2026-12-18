package main

import (
	"bytes"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/whatap/agentkubenetwork/internal/collector"
)

func setVersionForTest(t *testing.T, value string) {
	t.Helper()
	previous := version
	version = value
	t.Cleanup(func() { version = previous })
}

func captureStderr(t *testing.T) *bytes.Buffer {
	t.Helper()
	previous := stderr
	var buffer bytes.Buffer
	stderr = &buffer
	t.Cleanup(func() { stderr = previous })
	return &buffer
}

func TestMakefileVersionValidation(t *testing.T) {
	for _, target := range []string{"build", "image-binaries"} {
		t.Run(target, func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				version string
				valid   bool
			}{
				{"release", "0.2.0", true},
				{"git-describe", "v0.2.0-3-gabcdef1-dirty", true},
				{"slash", "bad/version", false},
				{"too-long", strings.Repeat("a", 65), false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					dir := t.TempDir()
					cmd := exec.Command("make", "-C", "../..", target,
						"GO=true", "VERSION="+tc.version,
						"BIN_DIR="+filepath.Join(dir, "bin"),
						"DIST_DIR="+filepath.Join(dir, "image-binaries"))
					output, err := cmd.CombinedOutput()
					if tc.valid {
						if err != nil {
							t.Fatalf("make %s rejected VERSION=%q: %v\n%s", target, tc.version, err, output)
						}
						return
					}
					if err == nil {
						t.Fatalf("make %s accepted VERSION=%q, want rejection\n%s", target, tc.version, output)
					}
					if !bytes.Contains(output, []byte("VERSION")) {
						t.Fatalf("make %s failed without a VERSION diagnostic: %v\n%s", target, err, output)
					}
				})
			}
		})
	}
}

func TestCLIVersionPrintsBuildVersionBeforeAnyValidation(t *testing.T) {
	setVersionForTest(t, "9.9.9")
	logs := captureStderr(t)
	// Invalid environment and an unattachable source must not hide the answer.
	t.Setenv("WHATAP_STDOUT", "bad")
	t.Setenv("WHATAP_LOG_LEVEL", "bad")
	for _, args := range [][]string{{"-version"}, {"-version", "-source=ebpf", "-export=tagcount"}} {
		var output bytes.Buffer
		err := runArgs(args, forbiddenInput{t}, &output, func(collector.OpenOptions) (collector.EventReader, error) {
			t.Fatal("-version attached the collector")
			return nil, nil
		})
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if output.String() != "agentkubenetwork 9.9.9\n" {
			t.Fatalf("%v printed %q", args, output.String())
		}
	}
	if logs.Len() != 0 {
		t.Fatalf("-version wrote operational logs: %q", logs.String())
	}
}

func TestCLIStartupLineNamesOnlyTheVersion(t *testing.T) {
	setVersionForTest(t, "1.2.3-test")
	for _, tc := range []struct {
		level string
		want  string
	}{
		{"info", "agentkubenetwork: starting version=1.2.3-test\n"},
		{"debug", "agentkubenetwork: starting version=1.2.3-test\n"},
		{"warn", ""},
		{"error", ""},
	} {
		t.Run(tc.level, func(t *testing.T) {
			clearLoggingEnvironment(t)
			logs := captureStderr(t)
			reader := &cliEventReader{}
			err := runArgs([]string{"-source=ebpf", "-pod-identity=false", "-conntrack=false", "-process=false", "-log-level=" + tc.level}, strings.NewReader(""), io.Discard, func(collector.OpenOptions) (collector.EventReader, error) {
				return reader, nil
			})
			if err != nil || !reader.closed {
				t.Fatalf("run failed: %v closed=%v", err, reader.closed)
			}
			if logs.String() != tc.want {
				t.Fatalf("startup line = %q, want %q", logs.String(), tc.want)
			}
		})
	}
	// The batch stdin path is a diagnostic tool, not the agent: no startup line.
	logs := captureStderr(t)
	if err := runArgs(nil, strings.NewReader(""), io.Discard, nil); err != nil || logs.Len() != 0 {
		t.Fatalf("batch path: err=%v logs=%q", err, logs.String())
	}
}
