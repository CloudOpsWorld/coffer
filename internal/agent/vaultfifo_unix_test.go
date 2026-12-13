//go:build unix

package agent

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"
)

// A FIFO at the vault path never stalls a locked-time audit write (and so
// s.mu): the refusal answers at once.
func TestLockedWriteVaultFIFO(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	if err := os.Remove(e.vaultPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(e.vaultPath, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	c := e.client(t)
	done := make(chan error, 1)
	go func() { _, err := c.Get("github"); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLocked) {
			t.Fatalf("get = %v, want ErrLocked", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a FIFO at the vault path stalled the agent")
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
}
