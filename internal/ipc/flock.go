//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package ipc

import (
	"errors"

	"golang.org/x/sys/unix"
)

// tryLock takes an exclusive, non-blocking flock on fd: errLocked if
// another process holds it.
func tryLock(fd int) error {
	err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		return errLocked
	}
	return err
}
