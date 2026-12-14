// Package ipctest gives tests short directories for Unix socket endpoints.
// It is imported only by _test.go files (and the e2e tests).
//
// A Unix socket path must fit sun_path: at most 103 bytes on macOS (104
// with the NUL) and 107 on Linux, or bind and connect fail with EINVAL.
// t.TempDir embeds the test name and, on macOS, lives under the long
// per-user $TMPDIR (/var/folders/xx/.../T/), so a socket inside it easily
// goes over. Dir is short and still under os.TempDir(), which test-hook
// builds of coffer require of COFFER_HOME.
package ipctest

import (
	"os"
	"runtime"
	"testing"
)

// MaxDirLen bounds the length of a directory Dir returns, leaving at least
// 31 bytes under the macOS limit for the names tests put in it (for
// example "/s/agent.sock", or "/home/agent.sock" for a COFFER_HOME).
const MaxDirLen = 72

// Dir returns a new, empty directory (0700) for socket endpoints, no
// longer than MaxDirLen, removed when the test ends. Register it before
// starting anything that listens in it: cleanups run last-in first-out,
// so the listener is closed before the directory is removed.
func Dir(tb testing.TB) string {
	tb.Helper()
	d, err := os.MkdirTemp("", "cf")
	if err != nil {
		tb.Fatalf("ipctest: %v", err)
	}
	if len(d) > MaxDirLen && runtime.GOOS != "windows" {
		// An unusually long $TMPDIR: fall back to /tmp.
		os.Remove(d)
		if d, err = os.MkdirTemp("/tmp", "cf"); err != nil {
			tb.Fatalf("ipctest: %v", err)
		}
	}
	tb.Cleanup(func() { os.RemoveAll(d) })
	if len(d) > MaxDirLen && runtime.GOOS != "windows" {
		tb.Fatalf("ipctest: no temp directory short enough for a Unix socket (%s is %d bytes, over %d)", d, len(d), MaxDirLen)
	}
	return d
}
