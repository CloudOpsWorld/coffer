//go:build windows

package transfer

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A-12 on Windows: a junction (a reparse point any user can create) at
// the pending path is deleted itself; its target is never touched.
func TestShredDoesNotFollowJunction(t *testing.T) {
	d := t.TempDir()
	target, p := filepath.Join(d, "target"), filepath.Join(d, "pending-enroll")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(target, "victim")
	if err := os.WriteFile(victim, []byte("precious data!"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", p, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if err := shredFile(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("junction not removed: %v", err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "precious data!" {
		t.Fatalf("junction target touched: %q %v", b, err)
	}
}
