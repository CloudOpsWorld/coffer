package vault

import (
	"errors"
	"os"
	"slices"
	"testing"

	"coffer/internal/hw/soft"
)

func TestDiscardRemovesFileAndDeviceKey(t *testing.T) {
	fh := soft.NewFakeHardware()
	e := newEnv(t, fh)
	v, rk := e.create(t)
	rk.Wipe()
	if err := v.Discard(); err != nil {
		t.Fatalf("Discard: %v", err)
	}
	if _, err := os.Stat(e.path); !os.IsNotExist(err) {
		t.Fatalf("vault file still there: %v", err)
	}
	if !slices.Contains(fh.Calls(), "Delete") {
		t.Fatalf("device key not deleted: calls %v", fh.Calls())
	}
	if err := v.Discard(); !errors.Is(err, ErrClosed) {
		t.Fatalf("second Discard: %v", err)
	}
}
