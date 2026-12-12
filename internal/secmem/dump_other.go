//go:build !linux && !darwin && !windows

package secmem

// DisableCoreDumps is a no-op on this platform.
func DisableCoreDumps() {}
