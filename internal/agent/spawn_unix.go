//go:build unix

package agent

import "syscall"

// detached starts the agent in its own session (no controlling terminal).
func detached() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setsid: true} }
