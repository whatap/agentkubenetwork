package collector

import (
	"errors"
)

var ErrUnsupportedPlatform = errors.New("eBPF collector is supported only on Linux")

type OpenOptions struct {
	OpenSSLLibraries []string
	// HTTP1RequestHeaders makes the kernel keep the first MAX_PAYLOAD_SIZE
	// bytes of every HTTP/1 request instead of only its request line, so the
	// Host header can be read. Off by default; set with router attribution.
	HTTP1RequestHeaders bool
}

type EventReader interface {
	Read() (Event, error)
	// Close must unblock a concurrent Read. A reader may additionally expose
	// InterruptRead to stop reading separately from releasing its resources.
	Close() error
}
