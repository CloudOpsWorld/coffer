//go:build linux

package linuxhw

import (
	"coffer/internal/hw"
	"coffer/internal/hw/tpmhw"
	"coffer/internal/tpm2"
)

// NewNVCounter returns the rollback counter on NV index idx (one per user:
// see tpmhw.ProvisionNVCounter), provisioning it: on first use a missing index is
// defined (owner hierarchy, empty owner auth) and incremented once; an
// index that exists must match coffer's template exactly, otherwise every
// call fails with tpm2.ErrForeignIndex. Errors surface from Read and
// Increment. The caller owns t.
//
// Use it only where defining the index is legitimate: setting up the first
// vault on this machine, or the counter rebase after an authenticated open
// under another counter. Everywhere else use OpenNVCounter, so that an
// index that vanished (TPM cleared, or removed to hide a rollback) is
// reported instead of being silently recreated.
func NewNVCounter(t *tpm2.TPM, idx tpm2.Handle) hw.Counter {
	return tpmhw.NewNVCounter(t, idx, true)
}

// OpenNVCounter is NewNVCounter without provisioning: a missing index is
// an error wrapping tpmhw.ErrCounterGone and hw.ErrHardwareGone, and
// nothing is ever defined.
func OpenNVCounter(t *tpm2.TPM, idx tpm2.Handle) hw.Counter {
	return tpmhw.NewNVCounter(t, idx, false)
}
