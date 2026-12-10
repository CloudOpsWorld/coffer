//go:build unix

package ipc

import (
	"net"
	"os"
	"path/filepath"
	"testing"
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
	dir := filepath.Join(t.TempDir(), "loose")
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
	name := filepath.Join(t.TempDir(), "s", "a.sock")
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crashed agent: close the fd but leave the file behind.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := os.Lstat(name); err != nil {
		t.Fatalf("stale socket not left behind: %v", err)
	}
	l2, err := Listen(name)
	if err != nil {
		t.Fatalf("Listen over stale socket: %v", err)
	}
	l2.Close()
}
