//go:build unix

package ipc

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"coffer/internal/ipc/ipctest"
)

func checkOnlyCurrentUser(t *testing.T, _ net.Listener, name string) {
	t.Helper()
	di, err := os.Stat(filepath.Dir(name))
	if err != nil {
		t.Fatal(err)
	}
	if m := di.Mode().Perm(); m != 0o700 {
		t.Fatalf("socket dir mode %o, want 700", m)
	}
	si, err := os.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	if si.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a socket", name)
	}
	if m := si.Mode().Perm(); m&0o077 != 0 {
		t.Fatalf("socket mode %o grants group/other access", m)
	}
}

func TestLooseExistingDirTightened(t *testing.T) {
	dir := filepath.Join(ipctest.Dir(t), "loose")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	l, err := Listen(filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer l.Close()
	di, _ := os.Stat(dir)
	if m := di.Mode().Perm(); m != 0o700 {
		t.Fatalf("dir mode %o after Listen, want 700", m)
	}
}

func TestStaleSocketReplaced(t *testing.T) {
	name := filepath.Join(ipctest.Dir(t), "s", "a.sock")
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crashed agent: close the fd and release the lock but
	// leave the socket file behind.
	ul := l.(*unixListener)
	ul.UnixListener.Close()
	ul.lock.Close()
	if _, err := os.Lstat(name); err != nil {
		t.Fatalf("stale socket not left behind: %v", err)
	}
	l2, err := Listen(name)
	if err != nil {
		t.Fatalf("Listen over stale socket: %v", err)
	}
	l2.Close()
}

// B-13: while an agent holds the endpoint, a second Listen gets ErrInUse
// even if the first does not answer (its lock is held), never replacing
// the live socket; a closed listener removes only its own socket file.
func TestListenLockedByLiveListener(t *testing.T) {
	name := filepath.Join(ipctest.Dir(t), "s", "a.sock")
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(name); !errors.Is(err, ErrInUse) {
		t.Fatalf("second Listen: %v, want ErrInUse", err)
	}
	// Replace the file under the first listener (as a racing agent could
	// have): closing the first must not delete the new one.
	os.Remove(name)
	other, err := net.Listen("unix", name)
	if err != nil {
		t.Fatal(err)
	}
	other.(*net.UnixListener).SetUnlinkOnClose(false)
	defer other.Close()
	l.Close()
	if _, err := os.Lstat(name); err != nil {
		t.Fatalf("closing the first listener removed another socket: %v", err)
	}
	// The lock is released: a new Listen may take over (the other socket
	// answers, so it is in use).
	if _, err := Listen(name); !errors.Is(err, ErrInUse) {
		t.Fatalf("Listen over a live socket: %v", err)
	}
}
