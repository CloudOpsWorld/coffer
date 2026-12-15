//go:build windows

package cli

import (
	"io"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// discardTerminalInput drops the console input fd has received but no one
// has read (the rest of a paste, typed-ahead lines). It cannot tell whether
// there was any: the console input buffer also holds events that are not
// text (key releases, focus, mouse), so it reports false.
func discardTerminalInput(fd int) bool {
	_ = windows.FlushConsoleInputBuffer(windows.Handle(fd))
	return false
}

// readLinesNoEcho reads lines from terminal fd until next reports that no
// more lines are needed, each with term.ReadPassword (echo off during
// each read: the console echoes input only while a read is under way, so
// a paste is not echoed between reads).
func readLinesNoEcho(fd int, _ io.Reader, next func([]byte) bool) ([]byte, error) {
	return collectLines(func() ([]byte, error) { return term.ReadPassword(fd) }, next)
}
