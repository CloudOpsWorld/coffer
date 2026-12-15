//go:build windows

package winhost

import (
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestOpenURLSchemes(t *testing.T) {
	for u, want := range map[string]bool{
		"https://example.com/help":   true,
		"http://example.com/":        true,
		"HTTPS://Example.com/":       true,
		"javascript:alert(1)":        false,
		"file:///C:/Windows/":        false,
		"ms-settings:privacy":        false,
		"":                           false,
		"https:":                     false,
		"https://":                   false,
		"https://a b/":               false,
		"https://a.example/\"x":      false,
		"\\\\server\\share":          false,
		"https://a.example/\x00":     false,
		" https://example.com/":      false,
		"https://example.com/?q=a&b": true,
	} {
		if got := allowedURL(u); got != want {
			t.Errorf("allowedURL(%q) = %v, want %v", u, got, want)
		}
	}
}

func TestParseHotkey(t *testing.T) {
	for s, want := range map[string][2]uint32{
		"ctrl+shift+space":   {modControl | modShift | modNoRepeat, 0x20},
		"Ctrl+Alt+K":         {modControl | modAlt | modNoRepeat, 'K'},
		"win+shift+1":        {modWin | modShift | modNoRepeat, '1'},
		"ctrl+shift+alt+f11": {modControl | modShift | modAlt | modNoRepeat, 0x7A},
	} {
		m, vk, err := parseHotkey(s)
		if err != nil || m != want[0] || vk != want[1] {
			t.Errorf("%q: %#x %#x %v, want %#x %#x", s, m, vk, err, want[0], want[1])
		}
	}
	for _, s := range []string{"", "space", "ctrl+", "ctrl+shift", "ctrl+banana", "ctrl+ctrl+a", "ctrl+a+b", "f13"} {
		if _, _, err := parseHotkey(s); err == nil {
			t.Errorf("%q: accepted", s)
		}
	}
}

func TestBackupName(t *testing.T) {
	if got := backupName(mustDate("2026-12-15")); got != "coffer-backup-2026-12-15.cbk" {
		t.Fatal(got)
	}
}

func mustDate(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

// The file dialog's COM setup (every slot but Show) on an STA thread: the
// suggested name reads back.
func TestDialogSetup(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		procCoInitializeEx.Call(0, 0x2)
		for _, save := range []bool{true, false} {
			dlg, err := newDialog(dialogSpec{save: save, title: "t", suggested: "coffer-backup-2026-12-15.cbk", ext: "cbk",
				filterName: "coffer backup", filterSpec: "*.cbk"})
			if err != nil {
				t.Error(err)
				return
			}
			var p *uint16
			if r := comCall(dlg, fdGetFileName, uintptr(unsafe.Pointer(&p))); int32(r) < 0 {
				t.Errorf("GetFileName: %#x", r)
			} else if got := windows.UTF16PtrToString(p); got != "coffer-backup-2026-12-15.cbk" {
				t.Errorf("save=%v: file name %q", save, got)
			}
			procCoTaskMemFree.Call(uintptr(unsafe.Pointer(p)))
			comRelease(dlg)
		}
	}()
	<-done
}
