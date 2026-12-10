package main_test

import (
	"os/exec"
	"strings"
	"testing"
)

var allowedPrefixes = []string{"coffer", "golang.org/x/crypto", "golang.org/x/sys", "golang.org/x/term"}

func hasPathPrefix(p, a string) bool {
	return p == a || strings.HasPrefix(p, a+"/")
}

func inModule(p string) bool { return hasPathPrefix(p, "coffer") }

// allowedPkg reports whether import path p (as printed by go list -test) is
// permitted. Generated test packages ("X.test", "X_test") are accepted only
// when X itself is in module coffer.
func allowedPkg(p string) bool {
	if i := strings.Index(p, " ["); i >= 0 {
		p = p[:i]
	}
	for _, a := range allowedPrefixes {
		if hasPathPrefix(p, a) {
			return true
		}
	}
	for _, suf := range []string{".test", "_test"} {
		if base, ok := strings.CutSuffix(p, suf); ok && inModule(base) {
			return true
		}
	}
	return false
}

func TestAllowedPkg(t *testing.T) {
	cases := []struct {
		p    string
		want bool
	}{
		{"coffer", true},
		{"coffer.test", true},
		{"coffer/internal/secmem", true},
		{"coffer/internal/secmem_test", true},
		{"coffer/internal/secmem [coffer/internal/secmem.test]", true},
		{"golang.org/x/sys/unix", true},
		{"golang.org/x/crypto_test", false},
		{"golang.org/x/sys.test", false},
		{"github.com/evil/x", false},
		{"golang.org/x/cryptoevil", false},
		{"cofferevil", false},
	}
	for _, c := range cases {
		if got := allowedPkg(c.p); got != c.want {
			t.Errorf("allowedPkg(%q) = %v, want %v", c.p, got, c.want)
		}
	}
}

func TestOnlyAllowedDeps(t *testing.T) {
	out, err := exec.Command("go", "list", "-test", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		p := strings.TrimSpace(line)
		if p != "" && !allowedPkg(p) {
			t.Errorf("disallowed dependency: %s", p)
		}
	}
}
