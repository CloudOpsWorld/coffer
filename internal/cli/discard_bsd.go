//go:build darwin || freebsd || netbsd || openbsd

package cli

import "golang.org/x/sys/unix"

// fionread is FIONREAD, _IOR('f', 127, int), the same on these systems
// (x/sys/unix does not define it).
const fionread = 0x4004667f

// discardTerminalInput drops the input terminal fd has received but no
// one has read (the rest of a paste, typed-ahead lines) and reports
// whether there was any.
func discardTerminalInput(fd int) bool {
	n, err := unix.IoctlGetInt(fd, fionread)
	_ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, 1) // FREAD: the input queue only
	return err == nil && n > 0
}
