//go:build linux

package linuxhw

import (
	"coffer/internal/hw"
	"coffer/internal/hw/tpmhw"
	"coffer/internal/tpm2"
)

// PINEnroller is implemented by the Presence NewPINPresence returns.
type PINEnroller interface {
	EnrollPIN(pin []byte) error
}

// NewPINPresence returns the TPM-checked presence PIN (tpmhw.PINPresence):
// its sealed object's handle lives in dir, and ask shows a prompt and
// returns the PIN typed. The result also implements PINEnroller. The
// caller owns t.
func NewPINPresence(t *tpm2.TPM, dir string, ask func(prompt string) ([]byte, error)) hw.Presence {
	return tpmhw.NewPINPresence(tpmhw.Fixed(t), dir, ask)
}
