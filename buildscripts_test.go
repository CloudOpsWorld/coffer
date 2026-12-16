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

// Alpha release (plan 2026-12-16, A2): the desktop app is cross-built for
// windows/amd64 only (the only vendored loader DLL is x64), through the
// release environment (CGO_ENABLED=0, vendor/ only), version-stamped, as a
// GUI-subsystem program (no console window).
func TestCrossBuildsDesktopWindowsAmd64(t *testing.T) {
	mk, ps := readFile(t, "Makefile"), readFile(t, "make.ps1")
	cross := makeTarget(t, mk, "cross")
	if !strings.Contains(cross, "./cmd/coffer-desktop") || !strings.Contains(cross, "dist/coffer-desktop-windows-amd64.exe") {
		t.Errorf("Makefile cross does not build dist/coffer-desktop-windows-amd64.exe:\n%s", cross)
	}
	if !strings.Contains(cross, "$(RELEASE_ENV) GOOS=windows GOARCH=amd64") || !strings.Contains(cross, "$(DESKTOP_LDFLAGS)") {
		t.Errorf("Makefile cross builds the desktop app outside $(RELEASE_ENV) or without $(DESKTOP_LDFLAGS):\n%s", cross)
	}
	if !strings.Contains(mk, "DESKTOP_LDFLAGS := -ldflags '-H windowsgui -X main.Version=$(SAFE_VERSION)'") {
		t.Error("Makefile DESKTOP_LDFLAGS is not the GUI subsystem with the validated version")
	}
	psCross := psTarget(t, ps, "cross")
	if !strings.Contains(psCross, "Invoke-DesktopBuild") || !strings.Contains(psCross, "$p -eq 'windows/amd64'") {
		t.Errorf("make.ps1 cross does not build the desktop app for windows/amd64 only:\n%s", psCross)
	}
	if !strings.Contains(ps, "-ldflags \"-H windowsgui -X main.Version=$(Get-CofferVersion)\" -o $Out ./cmd/coffer-desktop") {
		t.Error("make.ps1 Invoke-DesktopBuild is not a GUI-subsystem, version-stamped build of ./cmd/coffer-desktop")
	}
}

// A1, A3: package.sh packages only the CLI binaries per platform (the
// server and desktop binaries in dist/ are not platforms), ships the app,
// the hash-checked loader DLL and its licence in the windows/amd64 zip only.
func TestPackageScript(t *testing.T) {
	sh := readFile(t, "scripts/package.sh")
	if strings.Contains(sh, "for bin in dist/coffer-*;") {
		t.Error("package.sh globs dist/coffer-*, which also matches coffer-server-* and coffer-desktop-*")
	}
	for _, want := range []string{
		"for bin in dist/coffer-windows-* dist/coffer-linux-* dist/coffer-darwin-*",
		"dist/coffer-desktop-windows-amd64.exe",
		"third_party/webview2/x64/WebView2Loader.dll",
		"third_party/webview2/LICENSE.txt",
		"third_party/webview2/NOTICE.txt",
		"internal/desktop/webview2/loader.go",
		`if [ "$arch" = amd64 ]; then`,
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("package.sh lacks %q", want)
		}
	}
}

// A4, A8, A10: release.yml signs Windows binaries before packaging (so the
// checksums and attestation cover the signed bytes), never re-signs the
// Microsoft loader DLL, and publishes only from a pushed v* tag.
func TestReleaseWorkflowSigning(t *testing.T) {
	yml := readFile(t, ".github/workflows/release.yml")
	job := func(name string) string {
		i := strings.Index(yml, "\n  "+name+":\n")
		if i < 0 {
			t.Fatalf("release.yml has no job %s", name)
		}
		rest := yml[i+1:]
		if j := regexp.MustCompile(`\n  [a-z-]+:\n`).FindStringIndex(rest[1:]); j != nil {
			rest = rest[:j[0]+1]
		}
		return rest
	}
	sign, pkg, pub := job("sign"), job("package"), job("publish")
	if !strings.Contains(sign, "needs: build") || !strings.Contains(sign, "runs-on: windows-2025") ||
		!strings.Contains(sign, "scripts/sign-windows.ps1") {
		t.Errorf("sign job is not a windows job after build running scripts/sign-windows.ps1:\n%s", sign)
	}
	if strings.Contains(sign, "WebView2Loader") {
		t.Error("the sign job touches WebView2Loader.dll (Microsoft-signed, hash-pinned by the app)")
	}
	if !strings.Contains(pkg, "needs: [build, sign]") || !strings.Contains(pkg, "scripts/package.sh") {
		t.Errorf("package job does not package after signing:\n%s", pkg)
	}
	if !strings.Contains(pub, "needs: [build, sign, package]") {
		t.Errorf("publish does not wait for sign and package:\n%s", pub)
	}
	if !strings.Contains(pub, "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')") {
		t.Errorf("publish is not limited to pushed v* tags:\n%s", pub)
	}
	if !strings.Contains(pub, "--notes") || !strings.Contains(pub, "SIGNED") {
		t.Errorf("publish does not add the signing notice to the release notes:\n%s", pub)
	}
	sw := readFile(t, "scripts/sign-windows.ps1")
	if !strings.Contains(sw, "WebView2Loader") || !strings.Contains(sw, "never signed") {
		t.Error("sign-windows.ps1 does not refuse to sign the loader DLL")
	}
}
