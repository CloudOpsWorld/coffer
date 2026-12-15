//go:build windows

package cli

import "golang.org/x/sys/windows"

// discardTerminalInput drops the console input fd has received but no one
// has read (the rest of a paste, typed-ahead lines). It cannot tell whether
// there was any: the console input buffer also holds events that are not
// text (key releases, focus, mouse), so it reports false.
func discardTerminalInput(fd int) bool {
	_ = windows.FlushConsoleInputBuffer(windows.Handle(fd))
	return false
}
