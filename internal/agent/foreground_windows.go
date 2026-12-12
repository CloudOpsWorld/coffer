//go:build windows

package agent

import (
	"net"

	"coffer/internal/ipc"
	"golang.org/x/sys/windows"
)

var procAllowSetForegroundWindow = windows.NewLazySystemDLL("user32.dll").NewProc("AllowSetForegroundWindow")

// grantForeground lets the agent at the other end of c bring a Windows
// Hello prompt to the foreground (AllowSetForegroundWindow(agent pid)).
// The agent may be detached and windowless; Windows lets a process take
// the foreground only if one that may (this client, which the user just
// typed into) grants it, and the grant lasts until the user's next input
// elsewhere, so it is renewed before every request. Best effort: it fails
// harmlessly when this process may not set the foreground itself (e.g.
// it is not the foreground process: under Windows Terminal the terminal
// window belongs to another process). No wire change: the pid comes from
// the pipe (GetNamedPipeServerProcessId).
func grantForeground(c net.Conn) {
	pid, err := ipc.ServerPID(c)
	if err != nil || pid <= 0 {
		return
	}
	if procAllowSetForegroundWindow.Find() != nil {
		return
	}
	procAllowSetForegroundWindow.Call(uintptr(uint32(pid)))
}
