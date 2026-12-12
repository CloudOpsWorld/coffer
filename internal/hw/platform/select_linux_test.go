//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
)

// The Linux chain blocks auto-start only when nothing but the terminal can
// ask: no enrolled PIN (or no TPM) and no fprintd on the bus.
func TestLinuxChainNeedsTerminal(t *testing.T) {
	dir := t.TempDir()
	pin := filepath.Join(dir, pinFile)
	for _, tc := range []struct {
		tpm, pin, bus, want bool
	}{
		{false, false, false, true},
		{true, false, false, true},
		{false, true, false, true}, // a PIN file without a TPM cannot be used
		{true, true, false, false},
		{false, false, true, false},
		{true, false, true, false},
	} {
		os.Remove(pin)
		if tc.pin {
			if err := os.WriteFile(pin, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		bus := tc.bus
		c := linuxChain{chain: chain{soft.NewPresence(false)}, pinPath: pin, tpm: tc.tpm, onBus: func() bool { return bus }}
		if got := hw.NeedsTerminal(c); got != tc.want {
			t.Errorf("tpm=%v pin=%v fprintd=%v: NeedsTerminal %v, want %v", tc.tpm, tc.pin, tc.bus, got, tc.want)
		}
	}
}
