//go:build unix

package store

import (
	"os"
	"path/filepath"
	"testing"
)

// A-13: an existing data directory open to group or others is tightened
// to 0700; a symlinked one is refused.
func TestDirTightensExistingDirectory(t *testing.T) {
	d := filepath.Join(t.TempDir(), "coffer")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o775); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_HOME", d)
	if _, err := Dir(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(d)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v, want 0700", fi.Mode().Perm())
	}
}

func TestDirRefusesSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_HOME", link)
	if _, err := Dir(); err == nil {
		t.Fatal("Dir accepted a symlinked data directory")
	}
}

// A-13: a lock file planted as a symlink is not followed.
func TestLockRefusesSymlink(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "vault.coffer")
	if err := os.Symlink(target, p+".lock"); err != nil {
		t.Fatal(err)
	}
	if unlock, err := Lock(p); err == nil {
		unlock()
		t.Fatal("Lock followed a symlinked lock file")
	}
}
