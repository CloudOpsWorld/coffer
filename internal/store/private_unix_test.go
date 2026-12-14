//go:build unix

package store

import (
	"os"
	"path/filepath"
	"testing"
)

// CheckPrivate accepts mode 0600 and refuses a file group or others may
// read.
func TestCheckPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return CheckPrivate(f)
	}
	if err := check(); err != nil {
		t.Fatalf("0600 refused: %v", err)
	}
	os.Chmod(p, 0o640)
	if err := check(); err == nil {
		t.Fatal("0640 accepted")
	}
}
