//go:build windows

package secmem

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	procWerExclude   = kernel32.NewProc("WerRegisterExcludedMemoryBlock")
	procWerUnexclude = kernel32.NewProc("WerUnregisterExcludedMemoryBlock")
)

// lock pins b with VirtualLock. VirtualLock is page-granular and has no
// reference count (one VirtualUnlock unlocks the page for every locker), so
// this is best effort only. b is also excluded from Windows Error
// Reporting dumps of the process (WerRegisterExcludedMemoryBlock, best
// effort: older Windows or a full registration table refuse it; audit
// finding A-09).
func lock(b []byte) error {
	if procWerExclude.Find() == nil {
		_, _, _ = procWerExclude.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(uint32(len(b))))
	}
	return windows.VirtualLock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
}

func unlock(b []byte) error {
	if procWerUnexclude.Find() == nil {
		_, _, _ = procWerUnexclude.Call(uintptr(unsafe.Pointer(&b[0])))
	}
	return windows.VirtualUnlock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
}
