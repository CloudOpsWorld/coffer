package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A log path longer than MAX_PATH opens, as it does through os.Open.
func TestOpenRegularLongPath(t *testing.T) {
	dir := t.TempDir()
	for len(dir) < 300 {
		dir = filepath.Join(dir, strings.Repeat("d", 60))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenRegular(p)
	if err != nil {
		t.Fatalf("long path: %v", err)
	}
	f.Close()
}
