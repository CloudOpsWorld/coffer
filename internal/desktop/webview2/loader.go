//go:build windows

package webview2

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// LoaderSHA256 pins Microsoft's WebView2Loader.dll (x64) from the official
// SDK package Microsoft.Web.WebView2 1.0.4402.50 (third_party/webview2;
// spike ruling W1). Keep in step with third_party/webview2/README.md.
const LoaderSHA256 = "aab9cedc175f7c4173a864e4d8b5708ccde7a2bd5fd07ea7365e85944e6aaff3"

// DefaultLoaderPath is WebView2Loader.dll next to the running executable.
func DefaultLoaderPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), "WebView2Loader.dll"), nil
}

// verifyLoader checks that path (absolute) is the pinned loader and carries
// a valid Authenticode signature.
func verifyLoader(path string) error {
	h, err := openLocked(path)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return verifyOpen(path, h)
}

// loadLoader verifies path and loads it, holding the file open without
// write or delete sharing across the check and the load, so it cannot be
// swapped in between.
func loadLoader(path string) (*windows.DLL, error) {
	h, err := openLocked(path)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	if err := verifyOpen(path, h); err != nil {
		return nil, err
	}
	const searchDLLDir, searchSystem32 = 0x100, 0x800
	mod, err := windows.LoadLibraryEx(path, 0, searchDLLDir|searchSystem32)
	if err != nil {
		return nil, fmt.Errorf("webview2: load %s: %w", path, err)
	}
	return &windows.DLL{Name: path, Handle: mod}, nil
}

func openLocked(path string) (windows.Handle, error) {
	if !filepath.IsAbs(path) {
		return 0, fmt.Errorf("webview2: loader path %q is not absolute", path)
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return 0, fmt.Errorf("webview2: open loader %s: %w", path, err)
	}
	return h, nil
}

var errLoaderHash = errors.New("webview2: WebView2Loader.dll is not the pinned Microsoft build")

func verifyOpen(path string, h windows.Handle) error {
	sum := sha256.New()
	buf := make([]byte, 64<<10)
	for {
		var n uint32
		if err := windows.ReadFile(h, buf, &n, nil); err != nil {
			return fmt.Errorf("webview2: read loader: %w", err)
		}
		if n == 0 {
			break
		}
		sum.Write(buf[:n])
	}
	if hex.EncodeToString(sum.Sum(nil)) != LoaderSHA256 {
		return errLoaderHash
	}
	return verifyAuthenticode(path, h)
}

// verifyAuthenticode runs WinVerifyTrust on the open file, with no UI, no
// revocation check and no network retrieval (ruling R16: no network).
func verifyAuthenticode(path string, h windows.Handle) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p, File: h}
	d := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &d)
	d.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &d)
	if verr != nil {
		return fmt.Errorf("webview2: loader signature: %w", verr)
	}
	return nil
}
