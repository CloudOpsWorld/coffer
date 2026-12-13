//go:build unix

package audit

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

// I-1: a FIFO is refused, without blocking on the open.
func TestOpenSideRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log.tampered-fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	if _, err := openSide(p); !errors.Is(err, errNotRegular) {
		t.Fatalf("FIFO: %v", err)
	}
	if f, err := openNoFollow(p); err == nil { // no reader block either
		f.Close()
	}
}
