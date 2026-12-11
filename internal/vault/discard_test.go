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

// assertUntouched checks that a refused Discard left file and key alone.
func assertUntouched(t *testing.T, e *env, fh *soft.FakeHardware, v *Vault, err error) {
	t.Helper()
	if !errors.Is(err, ErrNotFresh) {
		t.Fatalf("Discard: %v, want ErrNotFresh", err)
	}
	if _, err := os.Stat(e.path); err != nil {
		t.Fatalf("vault file touched: %v", err)
	}
	if slices.Contains(fh.Calls(), "Delete") {
		t.Fatalf("device key deleted: %v", fh.Calls())
	}
	if _, err := v.Get("no such item"); errors.Is(err, ErrClosed) {
		t.Fatalf("refused Discard closed the vault: %v", err)
	}
}

func TestDiscardRefusesNonFreshVaults(t *testing.T) {
	t.Run("opened", func(t *testing.T) {
		fh := soft.NewFakeHardware()
		e := newEnv(t, fh)
		v, rk := e.create(t)
		rk.Wipe()
		v.Close()
		o, err := Open(e.path, pass, fh, e.ctr)
		if err != nil {
			t.Fatal(err)
		}
		defer o.Close()
		assertUntouched(t, e, fh, o, o.Discard())
	})
	t.Run("put and saved", func(t *testing.T) {
		fh := soft.NewFakeHardware()
		e := newEnv(t, fh)
		v, rk := e.create(t)
		rk.Wipe()
		defer v.Close()
		putAll(t, v, sampleItems()[:1])
		if err := v.Save(); err != nil {
			t.Fatal(err)
		}
		assertUntouched(t, e, fh, v, v.Discard())
	})
	t.Run("put unsaved", func(t *testing.T) {
		fh := soft.NewFakeHardware()
		e := newEnv(t, fh)
		v, rk := e.create(t)
		rk.Wipe()
		defer v.Close()
		putAll(t, v, sampleItems()[:1])
		assertUntouched(t, e, fh, v, v.Discard())
	})
	t.Run("saved by another instance", func(t *testing.T) {
		fh := soft.NewFakeHardware()
		e := newEnv(t, fh)
		v, rk := e.create(t)
		rk.Wipe()
		defer v.Close()
		o, err := Open(e.path, pass, fh, e.ctr)
		if err != nil {
			t.Fatal(err)
		}
		putAll(t, o, sampleItems()[:1])
		if err := o.Save(); err != nil {
			t.Fatal(err)
		}
		o.Close()
		assertUntouched(t, e, fh, v, v.Discard())
	})
}
