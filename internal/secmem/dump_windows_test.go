//go:build windows

package secmem

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A-09: on Windows a crash shows no Windows Error Reporting fault dialog
// (and with it no WER-collected report of the process).
func TestDisableCoreDumpsWindows(t *testing.T) {
	DisableCoreDumps()
	prev := windows.SetErrorMode(0)
	windows.SetErrorMode(prev)
	if prev&windows.SEM_NOGPFAULTERRORBOX == 0 {
		t.Fatalf("error mode %#x lacks SEM_NOGPFAULTERRORBOX", prev)
	}
}

// A-09: locked secret buffers are excluded from WER dumps (best effort:
// registration may be refused, but Lock/Unlock must still work).
func TestLockExcludesFromWER(t *testing.T) {
	unreg := windows.NewLazySystemDLL("kernel32.dll").NewProc("WerUnregisterExcludedMemoryBlock")
	if unreg.Find() != nil {
		t.Skip("WerUnregisterExcludedMemoryBlock not available")
	}
	b := make([]byte, 4096)
	if err := Lock(b); err != nil {
		t.Skipf("Lock: %v", err)
	}
	defer Unlock(b)
	// Unregistering succeeds only if Lock registered the block.
	if hr, _, _ := unreg.Call(uintptr(unsafe.Pointer(&b[0]))); hr != 0 {
		t.Fatalf("locked buffer was not excluded from WER dumps (unregister HRESULT %#x)", hr)
	}
}
