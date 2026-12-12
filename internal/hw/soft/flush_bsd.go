//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package soft

import (
	"os"

	"golang.org/x/sys/unix"
)

// flushTTYInput discards terminal input not yet read (TIOCFLUSH with
// FREAD, which is what tcflush(TCIFLUSH) does on the BSDs).
func flushTTYInput(f *os.File) error {
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, 1 /* FREAD */)
}
