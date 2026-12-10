//go:build windows

package secmem

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// lock pins b with VirtualLock. VirtualLock is page-granular and has no
// reference count (one VirtualUnlock unlocks the page for every locker), so
// this is best effort only.
func lock(b []byte) error {
	return windows.VirtualLock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
}

func unlock(b []byte) error {
	return windows.VirtualUnlock(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
}
