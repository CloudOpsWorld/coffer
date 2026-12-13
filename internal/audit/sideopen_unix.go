//go:build unix

package audit

import (
	"os"
	"syscall"
)

// openNoFollow opens p read-only without following a final symlink and
// without blocking on a FIFO.
func openNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// openAppendNoFollow opens (creating) p for appending without following a
// final symlink and without blocking on a FIFO (a write-only open of a
// FIFO with no reader fails with ENXIO). O_NONBLOCK has no effect on
// regular files.
func openAppendNoFollow(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
}
