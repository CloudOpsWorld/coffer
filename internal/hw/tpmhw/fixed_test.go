package tpmhw

import (
	"errors"
	"runtime"
	"testing"
	"time"

	"coffer/internal/tpm2"
)

type nopTransport struct{}

func (nopTransport) Send([]byte) ([]byte, error) { return nil, errors.New("nop transport") }
func (nopTransport) Close() error                { return nil }

// Audit D-05: Fixed keeps no process-wide reference to the TPM, so the
// per-operation TPMs of the Linux selection are collected after use
// instead of piling up in a global lock map.
func TestFixedKeepsNoGlobalReference(t *testing.T) {
	collected := make(chan struct{})
	func() {
		tp := tpm2.New(nopTransport{})
		runtime.SetFinalizer(tp, func(*tpm2.TPM) { close(collected) })
		_, release, err := Fixed(tp)()
		if err != nil {
			t.Fatal(err)
		}
		release()
	}()
	for i := 0; i < 50; i++ {
		runtime.GC()
		select {
		case <-collected:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("the TPM is still referenced after its Fixed operation ended")
}

// Fixed openers on the same TPM still run one operation at a time.
func TestFixedSerializes(t *testing.T) {
	tp := tpm2.New(nopTransport{})
	a, b := Fixed(tp), Fixed(tp)
	_, release, _ := a()
	got := make(chan struct{})
	go func() {
		_, r, _ := b()
		close(got)
		r()
	}()
	select {
	case <-got:
		t.Fatal("second operation ran while the first held the TPM")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("second operation never ran")
	}
}
