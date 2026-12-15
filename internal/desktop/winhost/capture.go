//go:build windows

package winhost

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// applyCapture sets or clears capture exclusion (WDA_EXCLUDEFROMCAPTURE)
// on both windows (desktop spec §8.5; spike ruling W3) and records the
// outcome for Status: a failure is never silent.
func (a *App) applyCapture(excluded bool) error {
	aff := uintptr(wdaNone)
	if excluded {
		aff = wdaExcludeFromCapture
	}
	var failed error
	for _, h := range []windows.HWND{a.main, a.quick} {
		if r, _, err := procSetWindowDisplayAffinity.Call(uintptr(h), aff); r == 0 && failed == nil {
			failed = err
		}
	}
	switch {
	case failed != nil && excluded:
		a.setNote("capture", fmt.Sprintf("screen capture could not be blocked (%v)", failed))
	case failed != nil:
		a.setNote("capture", fmt.Sprintf("screen capture could not be allowed (%v)", failed))
	case excluded:
		a.setNote("capture", "")
	default:
		a.setNote("capture", "screen capture is allowed until the app restarts")
	}
	return failed
}

// SetCaptureExcluded implements bridge.Host.
func (a *App) SetCaptureExcluded(on bool) error {
	var err error
	if !a.onUIWait(func() { err = a.applyCapture(on) }) {
		return errClosed
	}
	return err
}
