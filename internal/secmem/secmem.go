// Package secmem provides best-effort helpers for handling secret bytes:
// zeroing, pinning pages in RAM, and disabling core dumps.
package secmem

import (
	"errors"
	"runtime"
)

// ErrNotSupported is returned by Lock/Unlock on platforms without support.
var ErrNotSupported = errors.New("secmem: memory locking not supported")

// Wipe overwrites b with zeroes.
func Wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// Lock pins b's pages in RAM (mlock / VirtualLock). Best effort: callers may
// ignore the returned error.
func Lock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return lock(b)
}

// Unlock releases a prior Lock.
func Unlock(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return unlock(b)
}
