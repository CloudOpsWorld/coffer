//go:build e2e && unix

package e2e

import "syscall"

// detached starts a process in its own session, without a controlling
// terminal (like an auto-started agent).
func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
