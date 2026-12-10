//go:build darwin

package ipc

import (
	"bytes"
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// Peer reports the connecting process via LOCAL_PEERPID and its executable
// path via sysctl kern.procargs2 (no cgo; proc_pidpath would need libproc).
// exe is "" if it cannot be read; err is non-nil only when the pid itself is
// unknown. Not exercised on a real macOS host yet (cross-compiled only).
func Peer(c net.Conn) (pid int, exe string, err error) {
	err = rawFD(c, func(fd int) error {
		p, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		pid = p
		return err
	})
	if err != nil {
		return 0, "", fmt.Errorf("ipc: peer pid: %w", err)
	}
	return pid, exePath(pid), nil
}

// exePath reads the exec path recorded at exec time: kern.procargs2 is an
// int32 argc followed by the NUL-terminated executable path.
func exePath(pid int) string {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(b) < 5 {
		return ""
	}
	p := b[4:] // skip argc
	if i := bytes.IndexByte(p, 0); i >= 0 {
		p = p[:i]
	}
	return string(p)
}

// ParentChain returns up to max ancestors of pid (parent first) using
// kern.proc.pid; names are exec paths where readable, else p_comm. Display
// only.
func ParentChain(pid int, max int) []string {
	var out []string
	seen := map[int]bool{}
	for cur := pid; len(out) < max; {
		k, err := unix.SysctlKinfoProc("kern.proc.pid", cur)
		if err != nil {
			break
		}
		ppid := int(k.Eproc.Ppid)
		if ppid <= 0 || seen[ppid] {
			break
		}
		seen[cur] = true
		name := exePath(ppid)
		if name == "" {
			pk, err := unix.SysctlKinfoProc("kern.proc.pid", ppid)
			if err != nil {
				break
			}
			name = unix.ByteSliceToString(pk.Proc.P_comm[:])
		}
		out = append(out, name)
		cur = ppid
	}
	return out
}
