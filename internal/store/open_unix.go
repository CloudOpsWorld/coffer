//go:build unix

package store

import (
	"os"
	"syscall"
)

// openNonBlocking opens p read-only; the open never waits (a FIFO with no
// writer would block a plain open). It has no effect on regular files.
func openNonBlocking(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
