//go:build linux || freebsd || netbsd || openbsd || dragonfly

package soft

import (
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

// waitReadable waits until the terminal tty has input (true) or the cancel
// pipe is written (false). A hung-up terminal is io.EOF.
func waitReadable(tty, cancel int) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(tty), Events: unix.POLLIN}, {Fd: int32(cancel), Events: unix.POLLIN}}
	for {
		_, err := unix.Poll(fds, -1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		break
	}
	switch r := fds[0].Revents; {
	case fds[1].Revents != 0:
		return false, nil
	case r&unix.POLLIN != 0:
		return true, nil
	case r&unix.POLLNVAL != 0:
		return false, errors.New("terminal descriptor not pollable")
	case r&(unix.POLLHUP|unix.POLLERR) != 0:
		return false, io.EOF
	}
	return true, nil // spurious: the non-blocking read says EAGAIN
}
