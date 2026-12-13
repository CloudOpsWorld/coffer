package vault

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"coffer/internal/hw/soft"
)

// A lock (Wipe) during a passphrase check's KDF stops the check before
// the device is asked: no device (TPM) auth attempt is made for a vault
// that is gone, so a lock never adds to a dictionary-attack count (agent
// residual r4, S1b).
func TestVerifyPassphraseNoDeviceCallAfterWipe(t *testing.T) {
	fh := soft.NewFakeHardware()
	e := newEnv(t, fh)
	v, rk := e.create(t)
	rk.Wipe()
	before := len(fh.Calls())
	beforeVerifyDevice = func(v *Vault) { v.Wipe() }
	t.Cleanup(func() { beforeVerifyDevice = nil })
	err := v.VerifyPassphrase(pass)
	if !errors.Is(err, ErrClosed) {
		t.Errorf("VerifyPassphrase across a wipe: %v, want ErrClosed", err)
	}
	calls := fh.Calls()[before:]
	if slices.ContainsFunc(calls, func(c string) bool { return strings.HasPrefix(c, "Secret") }) {
		t.Fatalf("device asked after the wipe: %v", calls)
	}
}
