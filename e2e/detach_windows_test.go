//go:build e2e && windows

package e2e

import "syscall"

// detachedProcess is DETACHED_PROCESS: no console at all.
const detachedProcess = 0x00000008

// detached starts a process without a console (like an auto-started agent).
func detached() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: detachedProcess | syscall.CREATE_NEW_PROCESS_GROUP, HideWindow: true}
}
