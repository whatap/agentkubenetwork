package collector

import "testing"

func TestNetworkSpecSetsTheHTTPRequestHeaderSwitch(t *testing.T) {
	for _, on := range []bool{false, true} {
		spec, err := networkSpec(OpenOptions{HTTP1RequestHeaders: on})
		if err != nil {
			t.Fatal(err)
		}
		var got uint8
		if err := spec.Variables[httpRequestHeadersVariable].Get(&got); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]uint8{false: 0, true: 1}[on]; got != want {
			t.Fatalf("HTTP1RequestHeaders=%v: switch = %d, want %d", on, got, want)
		}
	}
	// The embedded default stays off, so loading without options is unchanged.
	spec, err := loadNetwork()
	if err != nil {
		t.Fatal(err)
	}
	var got uint8
	if err := spec.Variables[httpRequestHeadersVariable].Get(&got); err != nil || got != 0 {
		t.Fatalf("embedded default = %d (%v), want 0", got, err)
	}
}
