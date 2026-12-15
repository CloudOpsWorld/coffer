//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// repoFile returns the absolute path of a file relative to the repo root.
func repoFile(t *testing.T, rel string) string {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(here), "..", "..", rel)
}

func TestAdminOnly(t *testing.T) {
	if err := adminOnly(filepath.Join(os.Getenv("SystemRoot"), "System32")); err != nil {
		t.Fatalf("System32: %v", err)
	}
	if err := adminOnly(t.TempDir()); err == nil {
		t.Fatal("a user-owned folder passed")
	}
}

func TestLeafSigner(t *testing.T) {
	cert, err := leafSigner(repoFile(t, "third_party/webview2/x64/WebView2Loader.dll"))
	if err != nil || len(cert) == 0 {
		t.Fatalf("signed DLL: %d bytes, %v", len(cert), err)
	}
	exe, _ := os.Executable()
	if _, err := leafSigner(exe); err == nil {
		t.Fatal("the unsigned test binary has a signer")
	}
}

func TestVerifyAppRefuses(t *testing.T) {
	exe, _ := os.Executable()
	if err := verifyApp(exe); err == nil || !strings.Contains(err.Error(), appExeName) {
		t.Fatalf("test binary: %v", err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(t.TempDir(), appExeName)
	if err := os.WriteFile(fake, b, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := verifyApp(fake); err == nil {
		t.Fatal("a coffer-desktop.exe in a temp folder passed")
	}
}
