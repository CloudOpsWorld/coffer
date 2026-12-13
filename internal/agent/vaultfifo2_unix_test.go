//go:build unix

package agent

import (
	"os"
	"syscall"
	"testing"
)

// A FIFO swapped in at the vault path while unlocked never holds up a lock
// (which saves its audit head) or a shutdown; the vault is closed.
func TestLockShutdownVaultFIFOUnlocked(t *testing.T) {
	e := newEnv(t, &countingPresence{}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.vaultPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(e.vaultPath, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if err := promptly(t, "lock", c.Lock); err != nil {
		t.Fatal(err)
	}
	if st, err := c.Status(); err != nil || st.Unlocked {
		t.Fatalf("unlocked=%v, %v", st.Unlocked, err)
	}
	if err := promptly(t, "shutdown", e.client(t).Shutdown); err != nil {
		t.Fatal(err)
	}
}
