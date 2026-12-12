//go:build linux

package soft

import (
	"os"

	"golang.org/x/sys/unix"
)

// flushTTYInput discards terminal input not yet read (tcflush TCIFLUSH).
func flushTTYInput(f *os.File) error {
	return unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH)
}
