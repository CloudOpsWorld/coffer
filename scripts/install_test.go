// Package scripts holds tests of the release scripts in this folder.
package scripts

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// These tests run install.ps1 (Windows PowerShell 5.1) on scratch folders,
// a scratch registry key under HKCU\Software in place of the Run key, and
// -NoPath: they never touch the real Start menu, Run key or PATH (plan
// 2026-12-16-alpha-release, ruling A11).

type fixture struct {
	t        *testing.T
	archive  string // the unpacked release archive
	dest     string
	startDir string
	runKey   string // PowerShell path of the scratch Run key
	wv2Key   string // PowerShell path of a scratch WebView2 runtime key
}

func newFixture(t *testing.T, withDesktop bool) *fixture {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("install.ps1 is the Windows installer")
	}
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		t.Skip("powershell.exe not found")
	}
	root := t.TempDir()
	f := &fixture{t: t, archive: filepath.Join(root, "archive"), dest: filepath.Join(root, "dest"),
		startDir: filepath.Join(root, "startmenu")}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	f.runKey = `HKCU:\Software\coffer-install-test-` + hex.EncodeToString(b) + `\Run`
	f.wv2Key = `HKCU:\Software\coffer-install-test-` + hex.EncodeToString(b) + `\WebView2`
	t.Cleanup(func() {
		_ = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			`Remove-Item -Recurse -Force -LiteralPath 'HKCU:\Software\coffer-install-test-`+hex.EncodeToString(b)+`' -ErrorAction SilentlyContinue`).Run()
	})
	if err := os.MkdirAll(f.archive, 0o755); err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	f.write("install.ps1", string(src))
	f.write("coffer.exe", "not a real coffer")
	if withDesktop {
		f.write("coffer-desktop.exe", "not a real app")
		f.write("WebView2Loader.dll", "not a real loader")
	}
	return f
}

func (f *fixture) write(name, body string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.archive, name), []byte(body), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// run runs install.ps1 from the archive with the test's scratch locations
// plus extra arguments (PowerShell syntax); it returns the output and
// whether the script succeeded.
func (f *fixture) run(extra string) (string, bool) {
	f.t.Helper()
	return f.runScript(filepath.Join(f.archive, "install.ps1"), extra)
}

// runScript is run with another copy of install.ps1 (the installed one).
func (f *fixture) runScript(script, extra string) (string, bool) {
	f.t.Helper()
	cmd := "& " + psQuote(script) +
		" -Destination " + psQuote(f.dest) + " -NoPath -StartMenuDir " + psQuote(f.startDir) +
		" -RunKey " + psQuote(f.runKey) + " -WebView2Keys @(" + psQuote(f.wv2Key) + ") " + extra
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd).CombinedOutput()
	return string(out), err == nil
}

func (f *fixture) ps(script string) string {
	f.t.Helper()
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		f.t.Fatalf("powershell %s: %v\n%s", script, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (f *fixture) runValue() string {
	return f.ps("(Get-ItemProperty -LiteralPath " + psQuote(f.runKey) + " -Name coffer -ErrorAction SilentlyContinue).coffer")
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// sameFile: a and b name the same file, whatever their spelling (a short
// 8.3 name such as RUNNER~1 against the long one, or letter case).
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}

func TestInstallDesktopAndUninstall(t *testing.T) {
	f := newFixture(t, true)
	out, ok := f.run("-StartAtSignIn")
	if !ok {
		t.Fatalf("install failed:\n%s", out)
	}
	for _, n := range []string{"coffer.exe", "coffer-desktop.exe", "WebView2Loader.dll", "install.ps1"} {
		if !exists(filepath.Join(f.dest, n)) {
			t.Errorf("%s not installed", n)
		}
	}
	lnk := filepath.Join(f.startDir, "coffer.lnk")
	if !exists(lnk) {
		t.Fatalf("no Start menu shortcut %s:\n%s", lnk, out)
	}
	target := f.ps("(New-Object -ComObject WScript.Shell).CreateShortcut(" + psQuote(lnk) + ").TargetPath")
	if !sameFile(target, filepath.Join(f.dest, "coffer-desktop.exe")) {
		t.Errorf("shortcut target %q is not %s", target, filepath.Join(f.dest, "coffer-desktop.exe"))
	}
	want := `"` + filepath.Join(f.dest, "coffer-desktop.exe") + `" --hidden`
	if got := f.runValue(); got != want {
		t.Errorf("Run value %q, want %q", got, want)
	}
	// The scratch WebView2 key does not exist: the runtime counts as missing.
	if !strings.Contains(out, "WebView2 Runtime") || !strings.Contains(out, "go.microsoft.com/fwlink/p/?LinkId=2124703") {
		t.Errorf("no missing-runtime notice:\n%s", out)
	}

	// Something else in the install folder (and the vault, which is never
	// there) is left alone by an uninstall.
	other := filepath.Join(f.dest, "keep-me.txt")
	if err := os.WriteFile(other, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Uninstall with the installed copy of the script: the archive may be
	// long gone.
	out, ok = f.runScript(filepath.Join(f.dest, "install.ps1"), "-Uninstall")
	if !ok {
		t.Fatalf("uninstall failed:\n%s", out)
	}
	for _, n := range []string{"coffer.exe", "coffer-desktop.exe", "WebView2Loader.dll", "install.ps1"} {
		if exists(filepath.Join(f.dest, n)) {
			t.Errorf("%s left after uninstall", n)
		}
	}
	if exists(lnk) {
		t.Error("shortcut left after uninstall")
	}
	if got := f.runValue(); got != "" {
		t.Errorf("Run value left after uninstall: %q", got)
	}
	if !exists(other) {
		t.Error("uninstall removed a file it did not install")
	}
	if !strings.Contains(out, "vault") {
		t.Errorf("uninstall does not say the vault is kept:\n%s", out)
	}
	// Once that file is gone, a second uninstall removes the empty folder.
	_ = os.Remove(other)
	if out, ok = f.run("-Uninstall"); !ok || exists(f.dest) {
		t.Errorf("second uninstall: ok=%v, folder left=%v\n%s", ok, exists(f.dest), out)
	}
}

func TestInstallRuntimePresentNoSignIn(t *testing.T) {
	f := newFixture(t, true)
	f.ps("New-Item -Force -Path " + psQuote(f.wv2Key) + " | Out-Null; Set-ItemProperty -LiteralPath " + psQuote(f.wv2Key) + " -Name pv -Value '140.0.1.2'")
	out, ok := f.run("")
	if !ok {
		t.Fatalf("install failed:\n%s", out)
	}
	if strings.Contains(out, "LinkId=2124703") {
		t.Errorf("runtime present, yet the missing-runtime notice was shown:\n%s", out)
	}
	if got := f.runValue(); got != "" {
		t.Errorf("no -StartAtSignIn, yet a Run value: %q", got)
	}
}

// The windows/arm64 archive has no desktop app: the CLI alone installs.
func TestInstallCLIOnly(t *testing.T) {
	f := newFixture(t, false)
	out, ok := f.run("-StartAtSignIn")
	if !ok {
		t.Fatalf("install failed:\n%s", out)
	}
	if !exists(filepath.Join(f.dest, "coffer.exe")) {
		t.Error("coffer.exe not installed")
	}
	if exists(filepath.Join(f.startDir, "coffer.lnk")) || f.runValue() != "" {
		t.Error("shortcut or Run value for an archive without the desktop app")
	}
	if !strings.Contains(out, "no desktop app") {
		t.Errorf("does not say the archive has no desktop app:\n%s", out)
	}
}

// A running coffer from the install folder holds its file open: the
// script stops with a message instead of failing half-way.
func TestInstallRefusesWhileRunning(t *testing.T) {
	f := newFixture(t, true)
	if out, ok := f.run(""); !ok {
		t.Fatalf("install failed:\n%s", out)
	}
	ping, err := exec.LookPath("ping.exe")
	if err != nil {
		t.Skip("ping.exe not found")
	}
	b, err := os.ReadFile(ping)
	if err != nil {
		t.Fatal(err)
	}
	running := filepath.Join(f.dest, "coffer-desktop.exe")
	if err := os.WriteFile(running, b, 0o755); err != nil {
		t.Fatal(err)
	}
	p := exec.Command(running, "-n", "60", "127.0.0.1")
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Process.Kill(); _, _ = p.Process.Wait() }()
	time.Sleep(500 * time.Millisecond)
	for _, args := range []string{"", "-Uninstall"} {
		out, ok := f.run(args)
		if ok || !strings.Contains(out, "is running") {
			t.Errorf("%q while coffer-desktop runs: ok=%v\n%s", args, ok, out)
		}
	}
}
