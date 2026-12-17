//go:build !testhooks

package main

import (
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestReleaseBuildExcludesTestHooks (T12-1, T12-7): coffer-server's
// COFFER_TEST_* knobs exist only in a testhooks build: a release build
// lists no testhooks.go, and with COFFER_TEST_HEAD_INTERVAL set its
// server configuration keeps the server's own head interval and alert
// batch period (Config.HeadInterval zero: server.RepublishAfter and
// server.AlertBatchInterval).
func TestReleaseBuildExcludesTestHooks(t *testing.T) {
	t.Setenv("COFFER_TEST_HEAD_INTERVAL", "5s")
	if cfg := serverConfig(io.Discard, "d", nil, nil); testHooks != nil || cfg.HeadInterval != 0 {
		t.Fatalf("a release build honours COFFER_TEST_HEAD_INTERVAL: heads and batches every %v", cfg.HeadInterval)
	}
	if _, err := exec.LookPath("go"); err != nil {
		if os.Getenv("COFFER_SKIP_GOLIST") != "" {
			t.Skip("go tool not available (COFFER_SKIP_GOLIST set)")
		}
		t.Fatal("go tool not available: this guard must run; set COFFER_SKIP_GOLIST=1 to skip deliberately")
	}
	list := func(tags ...string) string {
		args := []string{"list"}
		if len(tags) > 0 {
			args = append(args, "-tags", strings.Join(tags, ","))
		}
		out, err := exec.Command("go", append(args, "-f", "{{.GoFiles}}", ".")...).CombinedOutput()
		if err != nil {
			t.Fatalf("go list: %v\n%s", err, out)
		}
		return string(out)
	}
	if got := list(); strings.Contains(got, "testhooks.go") || !strings.Contains(got, "main.go") {
		t.Errorf("release build files: %s", got)
	}
	if got := list("testhooks"); !strings.Contains(got, "testhooks.go") {
		t.Errorf("testhooks build files: %s", got)
	}
}
