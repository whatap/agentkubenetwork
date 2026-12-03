package l7

import (
	"bufio"
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// A peer that reads HTTP/1 more leniently than this parser must not be able to
// see a different host in the same bytes. net/http stands in for such a peer:
// it ends a line at a bare LF and joins a folded line to the header before it.
func TestHTTP1HostRejectsWhatALenientReaderSeesDifferently(t *testing.T) {
	for name, payload := range map[string]string{
		// net/http: the header block ends before "Host", which is body.
		"bare LF ends the request line": "POST / HTTP/1.0\n\r\nHost:body.example\r\n",
		"bare LF hides a second Host":   "GET / HTTP/1.1\r\nHost: shop.example\r\nX: a\nHost: other.example\r\n\r\n",
		"bare CR inside a later line":   "GET / HTTP/1.1\r\nHost: shop.example\r\nX: a\rb\r\n\r\n",
		// net/http: Host is "shop.example:80 81".
		"folded Host value":               "GET / HTTP/1.0\r\nhost:shop.example:80\r\n 81\r\n\r\n",
		"folded line cut by the capture":  "GET / HTTP/1.1\r\nHost: shop.example\r\n\tmore",
		"fold after another header":       "GET / HTTP/1.1\r\nHost: shop.example\r\nX: a\r\n b\r\n\r\n",
		"second Host cut by the capture":  "GET / HTTP/1.1\r\nHost: shop.example\r\nHost: oth",
		"second Host name only, then cut": "GET / HTTP/1.1\r\nHost: shop.example\r\nhOsT:",
	} {
		if got := parseHTTP1Host([]byte(payload)); got != "" {
			t.Errorf("%s: host = %q, want none", name, got)
		}
	}
	// What the capture limit cuts elsewhere does not cost the host already read.
	for name, payload := range map[string]string{
		"cut inside another header": "GET / HTTP/1.1\r\nHost: shop.example\r\nAccept: */",
		"cut before a header name":  "GET / HTTP/1.1\r\nHost: shop.example\r\nHos",
		"cut right after Host":      "GET / HTTP/1.1\r\nHost: shop.example\r\n",
	} {
		if got := parseHTTP1Host([]byte(payload)); got != "shop.example" {
			t.Errorf("%s: host = %q, want shop.example", name, got)
		}
	}
}

// FuzzHTTP1HostAgreesWithNetHTTP checks every emitted host three ways: it is in
// normal form, exactly one Host line is visible before the blank line, and when
// net/http accepts the whole request it reads the same host.
func FuzzHTTP1HostAgreesWithNetHTTP(f *testing.F) {
	for _, seed := range []string{
		"GET / HTTP/1.1\r\nHost: shop.example\r\n\r\n",
		"GET / HTTP/1.1\r\nhost:SHOP.Example:8443\r\nCookie: a=b\r\n\r\n",
		"POST /x HTTP/1.1\r\nX-Forwarded-Host: other.example\r\nHost: shop.example\r\n\r\nHost: body.example\r\n",
		"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n",
		"GET / HTTP/1.1\r\nHost : spaced.example\r\n\r\n",
		// Found by this fuzz test before the parser rejected them.
		"POST / HTTP/1.0\n\r\nHost:0\r\n",
		"GET / HTTP/1.\r\nHost:0\r\nHost:",
		"GET / HTTP/1.0\r\nhost:AAAA.Aaaa:0000\r\n 00000\r\n\r\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 256 { // the kernel capture limit
			payload = payload[:256]
		}
		// A host is read only from what the correlator accepted as a request.
		// That excludes absolute-form targets, whose URI host wins in net/http.
		if _, _, ok := parseHTTP1Request(payload, 256); !ok {
			return
		}
		got := parseHTTP1Host(payload)
		if got == "" {
			return
		}
		if !ValidHost(got) {
			t.Fatalf("host %q is not in normal form", got)
		}
		head := payload
		if end := bytes.Index(payload, []byte("\r\n\r\n")); end >= 0 {
			head = payload[:end+2]
		}
		hostLines := 0
		for _, line := range strings.Split(string(head), "\r\n")[1:] {
			if len(line) >= 5 && strings.EqualFold(line[:5], "host:") {
				hostLines++
			}
		}
		if hostLines != 1 {
			t.Fatalf("host %q read with %d Host lines in %q", got, hostLines, payload)
		}
		request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(payload)))
		if err != nil {
			return
		}
		if normalizeHost(request.Host) != got {
			t.Fatalf("host = %q, net/http read %q from %q", got, request.Host, payload)
		}
	})
}
