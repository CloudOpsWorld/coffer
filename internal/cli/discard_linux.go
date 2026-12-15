//go:build linux

package cli

import "golang.org/x/sys/unix"

// discardTerminalInput drops the input terminal fd has received but no
// one has read (the rest of a paste, typed-ahead lines) and reports
// whether there was any.
func discardTerminalInput(fd int) bool {
	n, err := unix.IoctlGetInt(fd, unix.TIOCINQ)
	_ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
	return err == nil && n > 0
}
