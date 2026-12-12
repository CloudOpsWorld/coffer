//go:build linux

package linuxhw

import (
	"testing"

	"coffer/internal/hw"
)

// The registered backend is constructible without touching a TPM (it
// opens the device per operation) and reports its name and strength.
func TestRegistered(t *testing.T) {
	be, err := hw.Lookup(BackendName, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if be.Name() != "tpm2-linux" || be.Strength() != hw.StrengthHardware {
		t.Fatalf("%s %v", be.Name(), be.Strength())
	}
	if _, ok := be.(hw.AuthBackend); !ok {
		t.Fatal("not an hw.AuthBackend")
	}
}
