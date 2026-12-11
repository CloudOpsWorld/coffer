package main

import (
	"os/exec"
	"strings"
	"testing"
)

func goFiles(t *testing.T, tags ...string) string {
	t.Helper()
	args := []string{"list"}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	args = append(args, "-f", "{{.GoFiles}}", ".")
	out, err := exec.Command("go", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	return string(out)
}

// TestReleaseBuildExcludesTestHooks: the COFFER_TEST_* hooks exist only in
// binaries built with -tags testhooks (ruling R7).
func TestReleaseBuildExcludesTestHooks(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not available")
	}
	if got := goFiles(t); strings.Contains(got, "testhooks.go") || !strings.Contains(got, "main.go") {
		t.Errorf("release build files: %s", got)
	}
	if got := goFiles(t, "testhooks"); !strings.Contains(got, "testhooks.go") {
		t.Errorf("testhooks build files: %s", got)
	}
}
