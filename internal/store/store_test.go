package store

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWriteAtomicReplaces(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.bin")
	if err := WriteAtomic(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(p, []byte("two")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "two" {
		t.Fatalf("got %q %v", b, err)
	}
	es, _ := os.ReadDir(filepath.Dir(p))
	if len(es) != 1 {
		t.Fatalf("leftover files: %v", es)
	}
}

func TestWriteAtomicCrashLeavesOld(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.bin")
	if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestCrashHelper")
	cmd.Env = append(os.Environ(), "COFFER_CRASH_HELPER="+p)
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("helper should exit 1, got %v", err)
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "old" {
		t.Fatalf("original damaged: %q %v", b, err)
	}
}

// TestCrashHelper runs only in the re-exec'd child.
func TestCrashHelper(t *testing.T) {
	p := os.Getenv("COFFER_CRASH_HELPER")
	if p == "" {
		t.Skip("helper process only")
	}
	beforeRename = func() { os.Exit(1) }
	_ = WriteAtomic(p, []byte("new"))
	os.Exit(0) // not reached if hook fired
}

func TestLockExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "v.bin")
	unlock, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(p); !errors.Is(err, ErrBusy) {
		t.Fatalf("want ErrBusy, got %v", err)
	}
	unlock()
	u2, err := Lock(p)
	if err != nil {
		t.Fatalf("relock: %v", err)
	}
	u2()
}

func TestInSyncFolder(t *testing.T) {
	sep := string(filepath.Separator)
	j := func(parts ...string) string {
		return sep + filepath.Join(parts...)
	}
	cases := []struct {
		path string
		want string
	}{
		{j("home", "u", "OneDrive", "coffer", "v"), "OneDrive"},
		{j("home", "u", "OneDrive - Contoso", "x"), "OneDrive"},
		{j("Users", "u", "Library", "Mobile Documents", "com~apple~CloudDocs", "x"), "iCloud Drive"},
		{j("Users", "u", "iCloud Drive", "x"), "iCloud Drive"},
		{j("home", "u", "Dropbox", "x"), "Dropbox"},
		{j("home", "u", "Google Drive", "x"), "Google Drive"},
		{j("home", "u", ".local", "share", "coffer", "vault"), ""},
	}
	for _, c := range cases {
		got, ok := InSyncFolder(c.path)
		if ok != (c.want != "") || got != c.want {
			t.Errorf("%s: got %q,%v want %q", c.path, got, ok, c.want)
		}
	}
}

func TestInSyncFolderOneDriveEnv(t *testing.T) {
	root := filepath.Join(t.TempDir(), "odroot")
	t.Setenv("OneDrive", root)
	if p, ok := InSyncFolder(filepath.Join(root, "a", "b")); !ok || p != "OneDrive" {
		t.Fatalf("got %q %v", p, ok)
	}
}

func TestDirHonoursEnv(t *testing.T) {
	d := filepath.Join(t.TempDir(), "h")
	t.Setenv("COFFER_HOME", d)
	got, err := Dir()
	if err != nil || got != d {
		t.Fatalf("got %q %v", got, err)
	}
	if st, err := os.Stat(d); err != nil || !st.IsDir() {
		t.Fatal("dir not created")
	}
	if vp, err := VaultPath(); err != nil || vp != filepath.Join(d, "vault.coffer") {
		t.Fatalf("vault path %s %v", vp, err)
	}
}

func TestSocketPathPerHome(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	t.Setenv("COFFER_HOME", a)
	pa, err := SocketPath()
	if err != nil {
		t.Fatal(err)
	}
	pa2, _ := SocketPath()
	t.Setenv("COFFER_HOME", b)
	pb, _ := SocketPath()
	if pa != pa2 || pa == pb {
		t.Fatalf("socket paths: %q %q %q", pa, pa2, pb)
	}
}
