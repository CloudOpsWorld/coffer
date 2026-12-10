package main_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestOnlyAllowedDeps(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	allowed := []string{"coffer", "golang.org/x/crypto", "golang.org/x/sys", "golang.org/x/term"}
	for _, p := range strings.Fields(string(out)) {
		ok := false
		for _, a := range allowed {
			if p == a || strings.HasPrefix(p, a+"/") {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("disallowed dependency: %s", p)
		}
	}
}
