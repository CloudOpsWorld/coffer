package main_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// makeTarget returns the recipe of Makefile target name.
func makeTarget(t *testing.T, mk, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?ms)^` + regexp.QuoteMeta(name) + `:[^\n]*\n((?:\t[^\n]*\n)*)`).FindStringSubmatch(mk)
	if m == nil {
		t.Fatalf("Makefile has no target %s", name)
	}
	return m[1]
}

// psTarget returns the switch branch of make.ps1 target name.
func psTarget(t *testing.T, ps, name string) string {
	t.Helper()
	i := strings.Index(ps, "    '"+name+"' {")
	if i < 0 {
		t.Fatalf("make.ps1 has no target %s", name)
	}
	rest := ps[i:]
	if j := strings.Index(rest[1:], "\n    '"); j >= 0 {
		rest = rest[:j+1]
	}
	return rest
}

// C-05: release cross builds contain no test-hook binary; those come from
// their own target, under their own root, with TESTHOOKS in the name.
func TestCrossBuildsNoTestHooks(t *testing.T) {
	mk, ps := readFile(t, "Makefile"), readFile(t, "make.ps1")
	for what, body := range map[string]string{"Makefile cross": makeTarget(t, mk, "cross"), "make.ps1 cross": psTarget(t, ps, "cross")} {
		if strings.Contains(body, "testhooks") {
			t.Errorf("%s builds test-hook binaries:\n%s", what, body)
		}
	}
	for what, body := range map[string]string{"Makefile testhooks-cross": makeTarget(t, mk, "testhooks-cross"),
		"make.ps1 testhooks-cross": psTarget(t, ps, "testhooks-cross")} {
		if !strings.Contains(body, "-tags testhooks") || !strings.Contains(body, "dist-testhooks/coffer-TESTHOOKS-") {
			t.Errorf("%s does not build into dist-testhooks/coffer-TESTHOOKS-*:\n%s", what, body)
		}
	}
}

// C-19: release builds stamp the version and resolve modules only from
// vendor/, never from the network.
func TestReleaseBuildsStampVersionOffline(t *testing.T) {
	mk, ps := readFile(t, "Makefile"), readFile(t, "make.ps1")
	for _, name := range []string{"build", "cross"} {
		body := makeTarget(t, mk, name)
		if !strings.Contains(body, "$(RELEASE_ENV)") || !strings.Contains(body, "$(LDFLAGS)") {
			t.Errorf("Makefile %s lacks $(RELEASE_ENV) / $(LDFLAGS):\n%s", name, body)
		}
		body = psTarget(t, ps, name)
		if !strings.Contains(body, "Invoke-ReleaseBuild") {
			t.Errorf("make.ps1 %s does not use Invoke-ReleaseBuild:\n%s", name, body)
		}
	}
	for _, want := range []string{"GOFLAGS=-mod=vendor", "GOPROXY=off", "GOTOOLCHAIN=local", "-X main.Version="} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile lacks %s", want)
		}
	}
	for _, want := range []string{"'-mod=vendor'", "'off'", "'local'", "-X main.Version="} {
		if !strings.Contains(ps, want) {
			t.Errorf("make.ps1 lacks %s", want)
		}
	}
}

// Security review: a tag name (or VERSION=...) can hold shell
// metacharacters. Both scripts use only a version of [A-Za-z0-9._+-]
// (else "dev"), and the Makefile quotes it in LDFLAGS.
func TestReleaseVersionValidated(t *testing.T) {
	mk, ps := readFile(t, "Makefile"), readFile(t, "make.ps1")
	for _, want := range []string{
		"LDFLAGS   := -ldflags '-X main.Version=$(SAFE_VERSION)'",
		"ifeq ($(strip $(version_rest))$(words $(VERSION)),1)",
		"SAFE_VERSION := dev",
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile lacks %q", want)
		}
	}
	if strings.Contains(mk, `main.Version=$(VERSION)`) {
		t.Error("Makefile passes the unvalidated $(VERSION) to the linker")
	}
	if !strings.Contains(ps, `-cnotmatch '^[A-Za-z0-9._+-]+$'`) {
		t.Error("make.ps1 does not validate the version")
	}
}
