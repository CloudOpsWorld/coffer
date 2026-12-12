//go:build !linux && !windows

package tpm2

// OpenDevice: this client supports TPMs on Linux and Windows only.
func OpenDevice() (Transport, error) { return nil, ErrNoTPM }
