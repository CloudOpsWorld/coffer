//go:build !windows && !linux && !(darwin && cgo)

package platform

import (
	"runtime"

	"coffer/internal/hw"
)

// Select returns the software selection: this build has no hardware
// support for its OS (a macOS build without cgo, or another OS).
func Select(dir string) hw.Selection {
	note := "this build has no hardware support on " + runtime.GOOS + "; using the software backends"
	if runtime.GOOS == "darwin" {
		note = "this macOS build was made without cgo, so it has no Secure Enclave, Touch ID or Keychain support; " +
			"using the software backends"
	}
	return choose(dir, probe{notes: []string{note}})
}
