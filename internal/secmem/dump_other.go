//go:build !linux

package secmem

// DisableCoreDumps is a no-op on this platform.
func DisableCoreDumps() {}
