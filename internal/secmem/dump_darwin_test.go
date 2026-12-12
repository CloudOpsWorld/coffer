//go:build darwin

package secmem

import (
	"testing"

	"golang.org/x/sys/unix"
)

// A-09: on macOS the core-file size limit is 0.
func TestDisableCoreDumpsDarwin(t *testing.T) {
	DisableCoreDumps()
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
		t.Fatal(err)
	}
	if rl.Cur != 0 || rl.Max != 0 {
		t.Fatalf("RLIMIT_CORE = %+v, want 0/0", rl)
	}
}
