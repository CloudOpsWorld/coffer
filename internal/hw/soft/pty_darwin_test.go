//go:build darwin

package soft

import (
	"bytes"
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY returns the master of a new pseudo-terminal and its slave's path
// (posix_openpt, grantpt, unlockpt, ptsname by their ioctls).
func openPTY(t *testing.T) (*os.File, string) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	rc, err := m.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var name [128]byte
	var cerr error
	rc.Control(func(fd uintptr) {
		for _, req := range []uintptr{unix.TIOCPTYGRANT, unix.TIOCPTYUNLK} {
			if _, _, e := unix.Syscall(unix.SYS_IOCTL, fd, req, 0); e != 0 {
				cerr = e
				return
			}
		}
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, fd, unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&name[0]))); e != 0 {
			cerr = e
		}
	})
	if cerr != nil {
		t.Fatal(cerr)
	}
	n := bytes.IndexByte(name[:], 0)
	if n < 0 {
		n = len(name)
	}
	return m, string(name[:n])
}
