//go:build unix

package ipc

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// errLocked: another process holds the endpoint's lock file.
var errLocked = errors.New("ipc: endpoint lock held")

// Listen listens on the Unix socket at path name. Its directory is created
// 0700 if missing; an existing directory must be a real directory owned by
// the current user and is tightened to 0700. The socket file is chmod 0600
// (the 0700 directory is the actual barrier).
//
// Replacing a stale socket is serialised (B-13): Listen first takes an
// exclusive flock on name+".lock", held until the listener is closed, so
// of two agents starting at once only one can test and replace the
// socket, and a live agent (busy or not) always yields ErrInUse. A
// socket left behind without a lock holder is stale and replaced (after
// a liveness dial, for an agent of an older version that held no lock).
// Close unlinks the socket only if it is still the one this listener
// created (same inode).
func Listen(name string) (net.Listener, error) {
	if err := checkPathLen(name); err != nil {
		return nil, err
	}
	dir := filepath.Dir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ipc: socket dir: %w", err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("ipc: socket dir: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("ipc: socket dir %s is not a directory", dir)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		return nil, fmt.Errorf("ipc: socket dir %s is not owned by the current user", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("ipc: socket dir: %w", err)
		}
	}
	lf, err := os.OpenFile(name+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ipc: lock file: %w", err)
	}
	if err := tryLock(int(lf.Fd())); err != nil {
		lf.Close()
		if errors.Is(err, errLocked) {
			return nil, fmt.Errorf("%w: %s", ErrInUse, name)
		}
		return nil, fmt.Errorf("ipc: lock file: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			lf.Close() // releases the lock
		}
	}()
	if si, err := os.Lstat(name); err == nil {
		if c, err := net.DialTimeout("unix", name, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("%w: %s", ErrInUse, name)
		}
		if si.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("ipc: %s exists and is not a socket", name)
		}
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("ipc: remove stale socket: %w", err)
		}
	}
	l, err := net.Listen("unix", name)
	if err != nil {
		return nil, fmt.Errorf("ipc: listen: %w", err)
	}
	ul := l.(*net.UnixListener)
	ul.SetUnlinkOnClose(false)
	if err := os.Chmod(name, 0o600); err != nil {
		l.Close()
		os.Remove(name)
		return nil, fmt.Errorf("ipc: chmod socket: %w", err)
	}
	mine, err := os.Lstat(name)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("ipc: socket: %w", err)
	}
	ok = true
	return &unixListener{UnixListener: ul, name: name, mine: mine, lock: lf}, nil
}

// unixListener holds the endpoint lock for its lifetime and unlinks only
// its own socket file.
type unixListener struct {
	*net.UnixListener
	name string
	mine os.FileInfo
	lock *os.File
	once sync.Once
}

func (l *unixListener) Close() error {
	err := l.UnixListener.Close()
	l.once.Do(func() {
		if cur, e := os.Lstat(l.name); e == nil && os.SameFile(cur, l.mine) {
			os.Remove(l.name)
		}
		l.lock.Close()
	})
	return err
}

// Dial connects to the Unix socket at path name.
func Dial(name string) (net.Conn, error) {
	if err := checkPathLen(name); err != nil {
		return nil, err
	}
	return net.Dial("unix", name)
}

// maxPathLen is the longest Unix socket path the system takes: sun_path
// less its terminating NUL (103 bytes on macOS and the BSDs, 107 on Linux).
var maxPathLen = len(syscall.RawSockaddrUnix{}.Path) - 1

// checkPathLen fails with ErrPathTooLong, naming the limit, for a socket
// path bind(2) and connect(2) would reject with a bare EINVAL (a long
// COFFER_HOME, or a long home directory on macOS).
func checkPathLen(name string) error {
	if len(name) > maxPathLen {
		return fmt.Errorf("%w: %s is %d bytes, over the %d-byte limit for Unix socket paths on this system; "+
			"set COFFER_HOME to a shorter directory", ErrPathTooLong, name, len(name), maxPathLen)
	}
	return nil
}

// rawFD runs f with the socket's file descriptor.
func rawFD(c net.Conn, f func(fd int) error) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ErrPeerUnknown
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = f(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

// EndpointOwner is meaningful on Windows only (B-15): a Unix socket lives
// in the current user's 0700 directory, so it is never foreign.
func EndpointOwner(string) (owner string, class OwnerClass, err error) { return "", OwnerExpected, nil }
