//go:build unix && !(linux || darwin || freebsd || openbsd || netbsd || dragonfly)

package ipc

// tryLock: no flock on this platform; the liveness dial alone decides
// (known-limitations: unsupported Unix platforms).
func tryLock(int) error { return nil }
