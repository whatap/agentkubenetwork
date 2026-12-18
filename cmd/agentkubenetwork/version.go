package main

import (
	"fmt"
	"io"
	"os"
)

// version is the build version, set at link time with
// -ldflags "-X main.version=<X.Y.Z>" (see the Makefile). Untagged builds keep "dev".
var version = "dev"

// stderr receives operational log lines: the startup line, TagCount summaries
// and nothing else. Tests replace it; telemetry never goes here.
var stderr io.Writer = os.Stderr

func writeVersion(w io.Writer) error {
	_, err := fmt.Fprintf(w, "agentkubenetwork %s\n", version)
	return err
}

// The startup line names only the build version, never configuration.
func writeStartupLine(w io.Writer, level string) error {
	if level != "info" && level != "debug" {
		return nil
	}
	if _, err := fmt.Fprintf(w, "agentkubenetwork: starting version=%s\n", version); err != nil {
		return fmt.Errorf("write startup log: %w", err)
	}
	return nil
}
