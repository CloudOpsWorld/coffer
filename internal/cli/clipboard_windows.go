//go:build windows

package cli

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// systemClipboard uses the Win32 clipboard API (CF_UNICODETEXT). Its token is
// the clipboard sequence number after our write: any later change bumps it.
type systemClipboard struct{}

var (
	user32                         = windows.NewLazySystemDLL("user32.dll")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procEmptyClipboard             = user32.NewProc("EmptyClipboard")
	procSetClipboardData           = user32.NewProc("SetClipboardData")
	procGetClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")
	procRegisterClipboardFormatW   = user32.NewProc("RegisterClipboardFormatW")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	procGetClipboardData           = user32.NewProc("GetClipboardData")
	procGlobalAlloc                = kernel32.NewProc("GlobalAlloc")
	procGlobalLock                 = kernel32.NewProc("GlobalLock")
	procGlobalUnlock               = kernel32.NewProc("GlobalUnlock")
	procGlobalFree                 = kernel32.NewProc("GlobalFree")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// openClipboard opens the clipboard, retrying briefly while another program
// holds it. The caller has locked the OS thread and must closeClipboard.
func openClipboard() error {
	var err error
	for i := 0; i < 20; i++ {
		var r uintptr
		r, _, err = procOpenClipboard.Call(0)
		if r != 0 {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("cannot open the clipboard: %w", err)
}

func closeClipboard() { procCloseClipboard.Call() }

func seqNumber() uint32 {
	r, _, _ := procGetClipboardSequenceNumber.Call()
	return uint32(r)
}

// toUTF16 converts UTF-8 secret bytes to a NUL-terminated UTF-16 buffer
// (invalid bytes become U+FFFD). The caller wipes it.
func toUTF16(b []byte) []uint16 {
	out := make([]uint16, 0, len(b)+1)
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		if r1, r2 := utf16.EncodeRune(r); r1 != utf8.RuneError {
			out = append(out, uint16(r1), uint16(r2))
		} else {
			out = append(out, uint16(r))
		}
	}
	return append(out, 0)
}

func wipe16(u []uint16) {
	for i := range u {
		u[i] = 0
	}
}

// clipOps are the clipboard calls of one write (a variable set for tests).
// The caller of open has locked the OS thread.
type clipOps struct {
	open     func() error
	close    func()
	empty    func() error
	register func(name string) (uint32, error)
	// set places a copy of b in format (the copy is the system's after
	// success, wiped and freed by set on failure).
	set func(format uint32, b []byte) error
	seq func() uint32
}

// noHistoryFormats keep clipboard content out of Windows clipboard history
// (Win+V) and Cloud Clipboard sync (Microsoft Learn, "Clipboard Formats":
// Cloud Clipboard and Clipboard History Formats). Exclude... takes any
// data; the other two a DWORD 0.
var noHistoryFormats = []struct {
	name string
	data []byte
}{
	{"ExcludeClipboardContentFromMonitorProcessing", []byte{0, 0, 0, 0}},
	{"CanIncludeInClipboardHistory", []byte{0, 0, 0, 0}},
	{"CanUploadToCloudClipboard", []byte{0, 0, 0, 0}},
}

// writeClipboard puts secret on the clipboard in one OpenClipboard
// session: first the no-history / no-cloud markers, then the text. If a
// marker cannot be set the secret is not placed (fail closed: it would go
// to the history). Returns the sequence number after the session.
func writeClipboard(ops clipOps, secret []byte) (any, error) {
	u := toUTF16(secret)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2)
	defer wipe16(u)
	if err := ops.open(); err != nil {
		return nil, err
	}
	open := true
	defer func() {
		if open {
			ops.close()
		}
	}()
	if err := ops.empty(); err != nil {
		return nil, err
	}
	for _, m := range noHistoryFormats {
		f, err := ops.register(m.name)
		if err == nil {
			err = ops.set(f, m.data)
		}
		if err != nil {
			_ = ops.empty()
			return nil, fmt.Errorf("cannot keep the secret out of clipboard history (%s): %w; nothing was copied", m.name, err)
		}
	}
	if err := ops.set(cfUnicodeText, b); err != nil {
		_ = ops.empty()
		return nil, err
	}
	// Read the sequence number once the clipboard is closed (whether it is
	// bumped on SetClipboardData or on close, this is then the value for
	// our content). A copy by another program within that instant would be
	// cleared in our place: an accepted, tiny window.
	ops.close()
	open = false
	return ops.seq(), nil
}

// sysClipOps are the Win32 clipboard calls.
var sysClipOps = clipOps{
	open:  openClipboard,
	close: closeClipboard,
	empty: func() error {
		if r, _, err := procEmptyClipboard.Call(); r == 0 {
			return fmt.Errorf("EmptyClipboard: %w", err)
		}
		return nil
	},
	register: func(name string) (uint32, error) {
		p, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return 0, err
		}
		r, _, err := procRegisterClipboardFormatW.Call(uintptr(unsafe.Pointer(p)))
		if r == 0 {
			return 0, fmt.Errorf("RegisterClipboardFormat: %w", err)
		}
		return uint32(r), nil
	},
	set: setClipboardBytes,
	seq: seqNumber,
}

// setClipboardBytes copies b into movable global memory and hands it to
// SetClipboardData; on failure the copy is wiped and freed.
func setClipboardBytes(format uint32, b []byte) error {
	h, _, err := procGlobalAlloc.Call(gmemMoveable, uintptr(len(b)))
	if h == 0 {
		return fmt.Errorf("GlobalAlloc: %w", err)
	}
	p, _, err := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return fmt.Errorf("GlobalLock: %w", err)
	}
	copy(globalBytes(p, len(b)), b)
	procGlobalUnlock.Call(h)
	if r, _, err := procSetClipboardData.Call(uintptr(format), h); r == 0 {
		// Still ours: wipe and free it.
		if p, _, _ := procGlobalLock.Call(h); p != 0 {
			clear(globalBytes(p, len(b)))
			procGlobalUnlock.Call(h)
		}
		procGlobalFree.Call(h)
		return fmt.Errorf("SetClipboardData: %w", err)
	}
	return nil // the system owns h now
}

func (systemClipboard) Write(secret []byte) (any, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return writeClipboard(sysClipOps, secret)
}

func (systemClipboard) Holds(tok any) bool {
	s, ok := tok.(uint32)
	return ok && s != 0 && seqNumber() == s
}

func (systemClipboard) Clear() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := openClipboard(); err != nil {
		return err
	}
	defer closeClipboard()
	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return errors.Join(errors.New("EmptyClipboard failed"), err)
	}
	return nil
}

// Available: the Win32 clipboard always exists.
func (systemClipboard) Available() error { return nil }

// globalBytes views n bytes of locked global memory at address p.
func globalBytes(p uintptr, n int) []byte {
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), n)
}

// readClipboardDWORD reports whether the registered format name is on the
// clipboard and, if its data has at least 4 bytes, its first DWORD (tests).
func readClipboardDWORD(name string) (v uint32, ok bool, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	f, err := sysClipOps.register(name)
	if err != nil {
		return 0, false, err
	}
	if r, _, _ := procIsClipboardFormatAvailable.Call(uintptr(f)); r == 0 {
		return 0, false, nil
	}
	if err := openClipboard(); err != nil {
		return 0, false, err
	}
	defer closeClipboard()
	h, _, err := procGetClipboardData.Call(uintptr(f))
	if h == 0 {
		return 0, true, fmt.Errorf("GetClipboardData: %w", err)
	}
	p, _, err := procGlobalLock.Call(h)
	if p == 0 {
		return 0, true, fmt.Errorf("GlobalLock: %w", err)
	}
	defer procGlobalUnlock.Call(h)
	b := globalBytes(p, 4)
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, true, nil
}
