package secmem

import (
	"errors"
	"syscall"
	"testing"
)

func TestWipeZeroes(t *testing.T) {
	b := []byte{1, 2, 3}
	Wipe(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, v)
		}
	}
}

// resourceLimited reports whether err is the platform legitimately refusing
// to pin memory (RLIMIT_MEMLOCK on unix, working-set quota on Windows).
func resourceLimited(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.Errno(1453))
}

func TestLockSmallBuffer(t *testing.T) {
	b := make([]byte, 4096)
	err := Lock(b)
	switch {
	case err == nil:
	case errors.Is(err, ErrNotSupported):
	case resourceLimited(err):
		t.Skipf("platform refused mlock due to resource limits: %v", err)
	default:
		t.Fatalf("Lock: want nil or ErrNotSupported, got %v", err)
	}
	err = Unlock(b)
	if err != nil && !errors.Is(err, ErrNotSupported) && !resourceLimited(err) {
		t.Fatalf("Unlock: want nil or ErrNotSupported, got %v", err)
	}
}
