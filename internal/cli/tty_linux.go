//go:build linux

package cli

import (
	"io"

	"golang.org/x/sys/unix"
)

// discardTerminalInput drops the input terminal fd has received but no
// one has read (the rest of a paste, typed-ahead lines) and reports
// whether there was any.
func discardTerminalInput(fd int) bool {
	n, err := unix.IoctlGetInt(fd, unix.TIOCINQ)
	_ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
	return err == nil && n > 0
}

// readLinesNoEcho reads lines from terminal fd (r) with echo off for the
// whole read, so no line of a paste that arrives between two reads is
// echoed, until next reports that no more lines are needed. The terminal
// state is restored once, at the end.
func readLinesNoEcho(fd int, r io.Reader, next func([]byte) bool) ([]byte, error) {
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	t := *old
	t.Lflag &^= unix.ECHO
	t.Lflag |= unix.ICANON | unix.ISIG
	t.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &t); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
	return collectLines(func() ([]byte, error) { return readLineBytes(r) }, next)
}
