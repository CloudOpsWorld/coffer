//go:build linux

package secmem

import "golang.org/x/sys/unix"

// DisableCoreDumps marks the process non-dumpable (PR_SET_DUMPABLE=0).
func DisableCoreDumps() {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
