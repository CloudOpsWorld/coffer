package main_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestOnlyAllowedDeps(t *testing.T) {
	out, err := exec.Command("go", "list", "-test", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	allowed := []string{"coffer", "golang.org/x/crypto", "golang.org/x/sys", "golang.org/x/term"}
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		// -test yields variants such as "pkg [pkg.test]" and "pkg.test".
		if i := strings.Index(p, " ["); i >= 0 {
			p = p[:i]
		}
		p = strings.TrimSuffix(p, ".test")
		p = strings.TrimSuffix(p, "_test")
		ok := false
		for _, a := range allowed {
			if p == a || strings.HasPrefix(p, a+"/") {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("disallowed dependency: %s", line)
		}
	}
}
