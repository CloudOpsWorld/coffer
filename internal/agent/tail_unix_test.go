//go:build unix

package agent

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// FR-2: a FIFO at the log path makes audit-show fail at once instead of
// blocking with s.mu held.
func TestTailLinesRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := tailLines(p, 5, 1<<20); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO at the log path: no error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("tailLines blocked on a FIFO")
	}
}
