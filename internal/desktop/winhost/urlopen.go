//go:build windows

package winhost

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"
)

var errURL = errors.New("only http and https links open")

// allowedURL reports whether u may be handed to the system browser: http
// or https with a host, and no control characters, spaces, quotes or
// backslashes anywhere (the bridge checks more strictly first).
func allowedURL(u string) bool {
	l := strings.ToLower(u)
	var rest string
	switch {
	case strings.HasPrefix(l, "https://"):
		rest = u[len("https://"):]
	case strings.HasPrefix(l, "http://"):
		rest = u[len("http://"):]
	default:
		return false
	}
	if rest == "" || strings.IndexAny(rest[:1], "/?#") == 0 {
		return false
	}
	for _, c := range u {
		if c <= ' ' || c == 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// OpenURL implements bridge.Host: the system's default browser opens u.
func (a *App) OpenURL(u string) error {
	if !allowedURL(u) {
		return errURL
	}
	r, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(utf16("open"))), uintptr(unsafe.Pointer(utf16(u))), 0, 0, swShowNormal)
	if r <= 32 {
		return fmt.Errorf("coffer-desktop: open link: ShellExecute %d", r)
	}
	return nil
}
