//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !windows

package cli

import (
	"io"

	"golang.org/x/term"
)

// discardTerminalInput cannot drop unread terminal input on this system.
func discardTerminalInput(int) bool { return false }

// readLinesNoEcho reads lines from terminal fd until next reports that no
// more lines are needed, each with term.ReadPassword (echo off during
// each read; this system has no single echo-off read here).
func readLinesNoEcho(fd int, _ io.Reader, next func([]byte) bool) ([]byte, error) {
	return collectLines(func() ([]byte, error) { return term.ReadPassword(fd) }, next)
}
