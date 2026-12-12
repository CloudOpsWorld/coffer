package main_test

import (
	"os"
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

// TestOnlyAllowedDeps lists the test and non-test imports of every
// package for each GOOS and build-tag set (and darwin with cgo), so an
// import added only in a linux, darwin, cgo or tagged file is checked too
// (audit C-16).
func TestOnlyAllowedDeps(t *testing.T) {
	for _, c := range buildConfigs() {
		t.Run(c.goos+"/"+c.tags+"/cgo"+c.cgo, func(t *testing.T) {
			t.Parallel()
			for _, p := range goList(t, c.goos, c.tags, c.cgo, "-test", "-deps", "-f",
				"{{if not .Standard}}{{.ImportPath}}{{end}}", "./...") {
				if !allowedPkg(p) {
					t.Errorf("GOOS=%s tags=%q cgo=%s: disallowed dependency: %s", c.goos, c.tags, c.cgo, p)
				}
			}
		})
	}
}

// TestVendoredModulesAllowed: vendor/modules.txt names only the allowed
// modules (a vendored module nothing imports yet is still a dependency).
func TestVendoredModulesAllowed(t *testing.T) {
	b, err := os.ReadFile("vendor/modules.txt")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "#" {
			continue
		}
		n++
		if !allowedPkg(f[1]) || inModule(f[1]) {
			t.Errorf("vendor/modules.txt: module %s is not allowed", f[1])
		}
	}
	if n == 0 {
		t.Fatal("vendor/modules.txt lists no module")
	}
}
