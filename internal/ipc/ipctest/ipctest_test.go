package ipctest

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The socket paths tests build in Dir stay well inside sun_path (103 bytes
// on macOS), even for a test whose name is long: t.TempDir would not.
func TestDirShortEnoughForSockets_WithAVeryLongTestNameLikeTheAgentAndCLITestsHave(t *testing.T) {
	d := Dir(t)
	if runtime.GOOS != "windows" && len(d) > MaxDirLen {
		t.Fatalf("Dir %s is %d bytes, over %d", d, len(d), MaxDirLen)
	}
	for _, rest := range [][]string{{"s", "agent.sock"}, {"s", "busy.sock"}, {"home", "agent.sock"}, {"home", "ssh.sock"}} {
		if p := filepath.Join(append([]string{d}, rest...)...); runtime.GOOS != "windows" && len(p) >= 100 {
			t.Errorf("socket path %s is %d bytes, want < 100", p, len(p))
		}
	}
	fi, err := os.Stat(d)
	if err != nil || !fi.IsDir() {
		t.Fatalf("Dir: %v %v", fi, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Errorf("Dir mode %o, want 700", fi.Mode().Perm())
	}
	if ents, _ := os.ReadDir(d); len(ents) != 0 {
		t.Errorf("Dir not empty: %v", ents)
	}
	// Under os.TempDir() when that is short (test-hook builds require a
	// COFFER_HOME there; the e2e tests put theirs in Dir).
	if tmp := os.TempDir(); len(tmp)+len("/cf4294967295") <= MaxDirLen && !strings.HasPrefix(d, filepath.Clean(tmp)) {
		t.Errorf("Dir %s is not under os.TempDir() %s", d, tmp)
	}
	if d2 := Dir(t); d2 == d {
		t.Errorf("Dir returned %s twice", d)
	}
}

func TestDirRemovedAtCleanup(t *testing.T) {
	var d string
	t.Run("sub", func(t *testing.T) {
		d = Dir(t)
		if err := os.WriteFile(filepath.Join(d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Stat(d); !os.IsNotExist(err) {
		t.Fatalf("%s left behind: %v", d, err)
	}
}
