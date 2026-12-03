package collector

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

// httpRequestHeadersVariable is the read-only BPF global that widens the HTTP/1
// request copy; see capture_http1_request_headers in bpf/flow.bpf.c.
const httpRequestHeadersVariable = "capture_http1_request_headers"

// networkSpec returns the embedded object with its load-time constants set.
func networkSpec(options OpenOptions) (*ebpf.CollectionSpec, error) {
	spec, err := loadNetwork()
	if err != nil {
		return nil, fmt.Errorf("load BPF spec: %w", err)
	}
	variable := spec.Variables[httpRequestHeadersVariable]
	if variable == nil || !variable.Constant() {
		return nil, errors.New("BPF object lacks the read-only HTTP/1 request header switch")
	}
	value := uint8(0)
	if options.HTTP1RequestHeaders {
		value = 1
	}
	if err := variable.Set(value); err != nil {
		return nil, fmt.Errorf("set HTTP/1 request header switch: %w", err)
	}
	return spec, nil
}
