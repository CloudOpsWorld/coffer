//go:build windows && webview2

package webview2

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// engineDir gives a test a WebView2 user data folder. The engine's
// processes let go of it shortly after its view closes (its crash reporter
// last), so it is removed at the test's end with a bounded wait; a
// t.TempDir is removed at once and fails the test ("Access is denied" on
// a *.pma metrics file). The folders the app derives from it (-quick, .rN)
// sit beside it in the same parent and go with it.
func engineDir(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("", "coffer-engine-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for t0 := time.Now(); ; time.Sleep(100 * time.Millisecond) {
			err := os.RemoveAll(root)
			if err == nil {
				return
			}
			if time.Since(t0) > 15*time.Second {
				t.Errorf("user data folder still held 15 s after the test: %v", err)
				return
			}
		}
	})
	dir := filepath.Join(root, "udf")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
