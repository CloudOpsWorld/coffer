//go:build windows

package cli

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// waitExit waits up to d for process pid to exit.
func waitExit(pid int, d time.Duration) error {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return nil // gone already (or not ours to wait on)
	}
	defer windows.CloseHandle(h)
	ev, err := windows.WaitForSingleObject(h, uint32(max(d, 0)/time.Millisecond))
	if err != nil {
		return err
	}
	if ev != windows.WAIT_OBJECT_0 {
		return errors.New("timed out")
	}
	return nil
}
