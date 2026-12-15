//go:build windows

package webview2

import (
	"os"
	"path/filepath"
	"testing"
)

// repoLoader is the vendored loader (third_party/webview2).
func repoLoader(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "..", "third_party", "webview2", "x64", "WebView2Loader.dll"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyLoaderAcceptsPinned(t *testing.T) {
	if err := verifyLoader(repoLoader(t)); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyLoaderRefusesAlteredFile(t *testing.T) {
	b, err := os.ReadFile(repoLoader(t))
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	p := filepath.Join(t.TempDir(), "WebView2Loader.dll")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyLoader(p); err == nil {
		t.Fatal("an altered loader was accepted")
	}
}

func TestVerifyLoaderRefusesOtherSignedDLL(t *testing.T) {
	// Signed by Microsoft, but not the pinned file.
	if err := verifyLoader(filepath.Join(os.Getenv("SystemRoot"), "System32", "user32.dll")); err == nil {
		t.Fatal("a different (validly signed) DLL was accepted")
	}
}

func TestVerifyLoaderRefusesRelativePath(t *testing.T) {
	if err := verifyLoader("WebView2Loader.dll"); err == nil {
		t.Fatal("a relative path was accepted (DLL search order)")
	}
}

func TestVerifyLoaderMissing(t *testing.T) {
	if err := verifyLoader(filepath.Join(t.TempDir(), "WebView2Loader.dll")); err == nil {
		t.Fatal("a missing loader was accepted")
	}
}
