//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !windows

package cli

// discardTerminalInput cannot drop unread terminal input on this system.
func discardTerminalInput(int) bool { return false }
