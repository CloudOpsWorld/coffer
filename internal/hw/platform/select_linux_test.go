//go:build linux

package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/tpm2"
)

// The Linux chain blocks auto-start only when nothing but the terminal can
// ask: no enrolled PIN (or no TPM) and no enrolled fingerprint.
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
		c := linuxChain{chain: chain{soft.NewPresence(false)}, pinPath: pin, tpm: tc.tpm, fingers: func() bool { return bus }}
		if got := hw.NeedsTerminal(c); got != tc.want {
			t.Errorf("tpm=%v pin=%v fprintd=%v: NeedsTerminal %v, want %v", tc.tpm, tc.pin, tc.bus, got, tc.want)
		}
	}
}

// The NV counter family binds only to an index of coffer's block named
// exactly as nvKind writes it; unbound, it is not set up (ErrHardwareGone)
// without touching the TPM.
func TestNVCounterBind(t *testing.T) {
	n := nvCounter{open: func() (*tpm2.TPM, func(), error) {
		t.Fatal("the TPM was opened")
		return nil, nil, nil
	}, uid: "1000"}
	if n.CounterKind() != "tpm-nv" {
		t.Fatalf("family kind %q", n.CounterKind())
	}
	if _, err := n.InUse(); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("unbound InUse: %v", err)
	}
	c, ok := n.Bind("tpm-nv:0x01ac0123")
	if !ok || hw.CounterKind(c) != "tpm-nv:0x01ac0123" || c.(nvCounter).idx != 0x01AC0123 {
		t.Fatalf("bind: %v %v", c, ok)
	}
	for _, k := range []string{"", "tpm-nv", "tpm-nv:0x01AC0123", "tpm-nv:0x01ad0000", "tpm-nv:0x0180000",
		"tpm-nv:0x01abffff", "dpapi", "tpm-nv:0x01ac01230"} {
		if _, ok := n.Bind(k); ok {
			t.Errorf("Bind(%q) accepted", k)
		}
	}
}
