//go:build !unix && !windows

package secmem

func lock(b []byte) error   { return ErrNotSupported }
func unlock(b []byte) error { return ErrNotSupported }
