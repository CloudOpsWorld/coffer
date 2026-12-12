//go:build linux && realhw

package linuxhw

import (
	"os"
	"testing"

	"coffer/internal/secmem"
)

// TestRealPinentry shows the real pinentry dialog: type 1234. Controller
// only (it raises an OS dialog): COFFER_REAL_HW=1 go test -tags realhw
// -run TestRealPinentry ./internal/hw/linuxhw/
func TestRealPinentry(t *testing.T) {
	if os.Getenv("COFFER_REAL_HW") != "1" {
		t.Skip("set COFFER_REAL_HW=1 (shows a pinentry dialog)")
	}
	pin, err := PinentryAsk("coffer: realhw test - type 1234 and press OK")
	if err != nil {
		t.Fatal(err)
	}
	defer secmem.Wipe(pin)
	if string(pin) != "1234" {
		t.Fatalf("got %d bytes, not 1234", len(pin))
	}
}
