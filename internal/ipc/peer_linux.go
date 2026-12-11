//go:build linux

package ipc

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// Peer reports the connecting process via SO_PEERCRED and its executable
// via /proc/<pid>/exe. A peer with a different uid yields ErrForeignUser. exe is "" if it cannot be read; err is non-nil only
// when the pid itself is unknown.
func Peer(c net.Conn) (pid int, exe string, err error) {
	err = rawFD(c, func(fd int) error {
		cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil {
			return err
		}
		if int(cred.Uid) != os.Getuid() {
			return ErrForeignUser
		}
		pid = int(cred.Pid)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForeignUser) {
			return 0, "", err
		}
		return 0, "", fmt.Errorf("ipc: peer credentials: %w", err)
	}
	exe, _ = os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	return pid, exe, nil
}

// stat returns the ppid and comm of pid from /proc/<pid>/stat. comm may
// contain spaces and parentheses, so fields are parsed after the last ')'.
func stat(pid int) (ppid int, comm string, ok bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, "", false
	}
	open, end := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if open < 0 || end < open {
		return 0, "", false
	}
	f := bytes.Fields(b[end+1:])
	if len(f) < 2 {
		return 0, "", false
	}
	ppid, err = strconv.Atoi(string(f[1]))
	return ppid, string(b[open+1 : end]), err == nil
}

// ParentChain returns up to max ancestors of pid (parent first): exe paths
// where readable, else comm names. Display only.
func ParentChain(pid int, max int) []string {
	var out []string
	seen := map[int]bool{}
	for cur := pid; len(out) < max; {
		ppid, _, ok := stat(cur)
		if !ok || ppid <= 0 || seen[ppid] {
			break
		}
		seen[cur] = true
		name, err := os.Readlink("/proc/" + strconv.Itoa(ppid) + "/exe")
		if err != nil {
			_, comm, ok := stat(ppid)
			if !ok {
				break
			}
			name = comm
		}
		out = append(out, name)
		cur = ppid
	}
	return out
}
