package secmem

import (
	"errors"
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

func TestLockSmallBuffer(t *testing.T) {
	b := make([]byte, 4096)
	if err := Lock(b); err != nil && !errors.Is(err, ErrNotSupported) {
		t.Logf("Lock best-effort failure (allowed): %v", err)
	}
	if err := Unlock(b); err != nil && !errors.Is(err, ErrNotSupported) {
		t.Logf("Unlock best-effort failure (allowed): %v", err)
	}
}
