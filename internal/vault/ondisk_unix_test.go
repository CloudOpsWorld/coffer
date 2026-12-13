//go:build unix

package vault

import (
	"os"
	"syscall"
	"testing"
	"time"

	"coffer/internal/hw/soft"
)

// A FIFO at the vault path never blocks Save.
func TestSaveVaultFIFO(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	rk.Wipe()
	defer v.Close()
	if err := os.Remove(e.path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(e.path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- v.Save() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Save over a FIFO succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Save blocked on a FIFO at the vault path")
	}
}
