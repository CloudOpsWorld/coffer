//go:build windows

package soft

import (
	"os"

	"golang.org/x/sys/windows"
)

// flushTTYInput discards console input not yet read (FlushConsoleInputBuffer).
func flushTTYInput(f *os.File) error { return windows.FlushConsoleInputBuffer(windows.Handle(f.Fd())) }
