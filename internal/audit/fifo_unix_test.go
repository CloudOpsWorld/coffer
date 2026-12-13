//go:build unix

package audit

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

// FR-2: a FIFO at the log path is refused by every reader without
// blocking, and the append handle refuses it too.
func TestLogReadersRefuseFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	checkNonRegularRefused(t, p)
	if _, err := openAppend(p); !errors.Is(err, errNotRegular) {
		t.Fatalf("append handle on a FIFO: %v", err)
	}
	if f, err := openAppendNoFollow(p); err == nil { // ENXIO: no reader, no block
		f.Close()
		t.Fatal("O_NONBLOCK write open of a reader-less FIFO succeeded")
	}
}
