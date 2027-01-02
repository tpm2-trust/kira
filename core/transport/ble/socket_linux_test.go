//go:build linux

package ble

import (
	"math"
	"strings"
	"testing"
)

// An adapter number outside the kernel's u16 index is refused before any
// socket is opened, instead of wrapping into another adapter's index.
func TestOpenUserChannelRefusesIndexOutOfRange(t *testing.T) {
	for _, dev := range []int{-2, math.MaxUint16 + 1, math.MaxUint16 + 2} {
		tr, release, err := openUserChannel(dev, false, nil, nil)
		if err == nil || tr != nil || release != nil {
			t.Fatalf("hci%d: got transport %v, release set %t, error %v; want an error alone", dev, tr, release != nil, err)
		}
		if !strings.Contains(err.Error(), "an adapter is hci0 to hci65535") {
			t.Errorf("hci%d: %v", dev, err)
		}
	}
}
