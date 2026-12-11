//go:build unix

package cli

import (
	"errors"
	"syscall"
	"time"
)

// waitExit waits up to d for process pid to exit (polling kill(pid, 0)).
func waitExit(pid int, d time.Duration) error {
	deadline := time.Now().Add(d)
	for {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
