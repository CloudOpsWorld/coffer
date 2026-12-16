//go:build !windows

package agent

import "errors"

// verifyApp: the app identity check exists on Windows only for now (no
// macOS or Linux app yet; ruling P2-4), so one-use unlock is off here.
func verifyApp(string) error {
	return errors.New("one-use unlock: the app identity check is not available on this OS")
}
