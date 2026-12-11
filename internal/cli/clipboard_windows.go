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

func (systemClipboard) Write(secret []byte) (any, error) {
	u := toUTF16(secret)
	defer wipe16(u)
	size := uintptr(len(u)) * 2

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := openClipboard(); err != nil {
		return nil, err
	}
	open := true
	defer func() {
		if open {
			closeClipboard()
		}
	}()
	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return nil, fmt.Errorf("EmptyClipboard: %w", err)
	}
	h, _, err := procGlobalAlloc.Call(gmemMoveable, size)
	if h == 0 {
		return nil, fmt.Errorf("GlobalAlloc: %w", err)
	}
	p, _, err := procGlobalLock.Call(h)
	if p == 0 {
		procGlobalFree.Call(h)
		return nil, fmt.Errorf("GlobalLock: %w", err)
	}
	dst := globalSlice(p, len(u))
	copy(dst, u)
	procGlobalUnlock.Call(h)
	if r, _, err := procSetClipboardData.Call(cfUnicodeText, h); r == 0 {
		// Still ours: wipe and free it.
		if p, _, _ := procGlobalLock.Call(h); p != 0 {
			wipe16(globalSlice(p, len(u)))
			procGlobalUnlock.Call(h)
		}
		procGlobalFree.Call(h)
		return nil, fmt.Errorf("SetClipboardData: %w", err)
	}
	// The system owns h now. Read the sequence number once the clipboard is
	// closed (whether it is bumped on SetClipboardData or on close, this is
	// then the value for our content). A copy by another program within
	// that instant would be cleared in our place: an accepted, tiny window.
	closeClipboard()
	open = false
	return seqNumber(), nil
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

// globalSlice views n uint16s of locked global memory at address p (a
// GlobalLock result: memory outside the Go heap, so the uintptr is stable).
func globalSlice(p uintptr, n int) []uint16 {
	return unsafe.Slice(*(**uint16)(unsafe.Pointer(&p)), n)
}

// Available: the Win32 clipboard always exists.
func (systemClipboard) Available() error { return nil }
