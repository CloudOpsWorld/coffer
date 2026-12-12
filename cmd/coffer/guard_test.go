package main

import (
	"os"
	"path/filepath"
	"testing"
)

// C-05: a test-hook build refuses to run unless COFFER_HOME names a
// directory under the system temp directory, so it never touches a real
// data directory.
func TestTestHookHomeGuard(t *testing.T) {
	tmp := t.TempDir()
	home, _ := os.UserHomeDir()
	cases := []struct {
		home string
		ok   bool
	}{
		{"", false},
		{filepath.Join(home, ".coffer-real"), false},
		{filepath.Join(tmp, "machine-a"), true},
		{tmp, true},
		{filepath.Join(os.TempDir(), "..", "elsewhere"), false},
		{"relative/dir", false},
	}
	for _, c := range cases {
		err := testHookHomeGuard(func(k string) string {
			if k == "COFFER_HOME" {
				return c.home
			}
			return ""
		})
		if (err == nil) != c.ok {
			t.Errorf("COFFER_HOME=%q: %v, want ok=%v", c.home, err, c.ok)
		}
	}
}
