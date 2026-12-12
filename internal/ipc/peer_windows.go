//go:build windows

package ipc

import (
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Peer reports the connecting process of a server-side pipe connection
// (GetNamedPipeClientProcessId) and its image path
// (QueryFullProcessImageName). exe is "" if the image path cannot be read;
// err is non-nil only when the pid itself is unknown.
func Peer(c net.Conn) (pid int, exe string, err error) {
	pc, ok := c.(*pipeConn)
	if !ok || !pc.server {
		return 0, "", ErrPeerUnknown
	}
	var p uint32
	if err := windows.GetNamedPipeClientProcessId(pc.h, &p); err != nil {
		return 0, "", fmt.Errorf("ipc: client pid: %w", err)
	}
	exe, _ = exePath(p)
	return int(p), exe, nil
}

func exePath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// ParentChain returns up to max ancestors of pid (parent first), as image
// paths where readable, else image names, from a toolhelp snapshot. Display
// only: a parent pid may have been reused by an unrelated process.
func ParentChain(pid int, max int) []string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	type proc struct {
		ppid uint32
		name string
	}
	procs := map[uint32]proc{}
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		procs[e.ProcessID] = proc{e.ParentProcessID, windows.UTF16ToString(e.ExeFile[:])}
	}
	var out []string
	seen := map[uint32]bool{}
	cur := uint32(pid)
	for len(out) < max {
		p, ok := procs[cur]
		if !ok || p.ppid == 0 || p.ppid == cur || seen[p.ppid] {
			break
		}
		seen[cur] = true
		parent, ok := procs[p.ppid]
		if !ok {
			break // parent has exited
		}
		name := parent.name
		if full, err := exePath(p.ppid); err == nil && full != "" {
			name = full
		}
		out = append(out, name)
		cur = p.ppid
	}
	return out
}

// ServerPID reports the process at the server end of a client-side pipe
// connection from Dial (GetNamedPipeServerProcessId): the agent, whose
// pipe DACL and owner Dial has already checked.
func ServerPID(c net.Conn) (int, error) {
	pc, ok := c.(*pipeConn)
	if !ok || pc.server {
		return 0, ErrPeerUnknown
	}
	var p uint32
	if err := windows.GetNamedPipeServerProcessId(pc.h, &p); err != nil {
		return 0, fmt.Errorf("ipc: server pid: %w", err)
	}
	return int(p), nil
}
