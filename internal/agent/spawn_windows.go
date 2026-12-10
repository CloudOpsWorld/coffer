//go:build windows

package agent

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// detached starts the agent without a console, in its own process group.
func detached() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP, HideWindow: true}
}
