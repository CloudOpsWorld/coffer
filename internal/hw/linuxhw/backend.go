//go:build linux

// Package linuxhw is the Linux glue for coffer's TPM 2.0 hardware: it names
// the TPM device backend "tpm2-linux", registers it with hw (opening
// /dev/tpmrm0 per operation) and wires the NV rollback counter and the
// presence PIN. The TPM logic itself is OS-neutral, in internal/hw/tpmhw.
package linuxhw

import (
	"coffer/internal/hw"
	"coffer/internal/hw/tpmhw"
	"coffer/internal/tpm2"
)

// BackendName is the device-slot backend name of the Linux TPM backend.
const BackendName = "tpm2-linux"

func init() {
	// hw.Lookup's backends have no Close, so the registered backend holds
	// no transport: it opens /dev/tpmrm0 for each operation and closes it
	// afterwards (the kernel resource manager flushes what was left).
	hw.Register(BackendName, func(string) (hw.Backend, error) {
		return tpmhw.NewDevice(BackendName, tpmhw.OpenDevice), nil
	})
}

// NewTPMBackend returns the TPM sealed-device-secret backend on t (an
// hw.AuthBackend: the sealed object's authValue derives from the
// passphrase; see tpmhw.Device). The caller owns t and closes it after
// the backend's last use.
func NewTPMBackend(t *tpm2.TPM) hw.AuthBackend {
	return tpmhw.NewDevice(BackendName, tpmhw.Fixed(t))
}
