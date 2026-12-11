//go:build darwin

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Peer reports the connecting process via LOCAL_PEERPID and its executable
// path via proc_info(PROC_PIDPATHINFO), i.e. what libproc's proc_pidpath
// does, as a raw syscall (no cgo). The path is kernel-owned state, unlike
// kern.procargs2 which lives in the target's writable memory and could be
// forged by the peer. exe is "" if it cannot be read (callers must treat ""
// as an unidentified peer); err is non-nil only when the pid itself is
// unknown. A peer with a different uid (LOCAL_PEERCRED) yields
// ErrForeignUser. Not exercised on a real macOS host yet (cross-compiled only).
func Peer(c net.Conn) (pid int, exe string, err error) {
	err = rawFD(c, func(fd int) error {
		cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			return err
		}
		if int(cred.Uid) != os.Getuid() {
			return ErrForeignUser
		}
		p, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		pid = p
		return err
	})
	if errors.Is(err, ErrForeignUser) {
		return 0, "", err
	}
	if err != nil {
		return 0, "", fmt.Errorf("ipc: peer pid: %w", err)
	}
	return pid, exePath(pid), nil
}

const (
	procInfoCallPIDInfo = 2    // PROC_INFO_CALL_PIDINFO
	procPIDPathInfo     = 11   // PROC_PIDPATHINFO
	procPIDPathInfoSize = 4096 // PROC_PIDPATHINFO_MAXSIZE = 4*MAXPATHLEN
)

// exePath returns the executable path of pid from the kernel, or "".
func exePath(pid int) string {
	buf := make([]byte, procPIDPathInfoSize) // heap: the kernel writes into it
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), procPIDPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 { // like libproc, take the NUL-terminated string, not the return value
		return ""
	}
	return unix.ByteSliceToString(buf)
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
