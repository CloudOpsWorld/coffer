//go:build darwin

package soft

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitReadable waits until the terminal tty has input (true) or the cancel
// pipe is written (false). macOS's poll(2) does not support devices, so
// this uses select(2), whose descriptor sets stop at FD_SETSIZE (1024): a
// higher descriptor fails closed.
func waitReadable(tty, cancel int) (bool, error) {
	const setSize = len(unix.FdSet{}.Bits) * 32
	if tty >= setSize || cancel >= setSize {
		return false, errors.New("terminal descriptor too high for select")
	}
	for {
		var r unix.FdSet
		r.Set(tty)
		r.Set(cancel)
		_, err := unix.Select(max(tty, cancel)+1, &r, nil, nil, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return false, err
		}
		if r.IsSet(cancel) {
			return false, nil
		}
		if r.IsSet(tty) {
			return true, nil
		}
	}
}
