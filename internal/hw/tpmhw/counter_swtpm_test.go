//go:build linux && swtpm

package tpmhw

// swtpm check of the controller ruling on the NV TOCTOU: an index swapped
// between the public-area check and NV_Read / NV_Increment is refused by
// the TPM, because the bound session's HMAC covers the checked name. NV is
// Linux/swtpm only (Windows TBS blocks NV_DefineSpace); nothing here runs
// on real hardware.

import (
	"errors"
	"testing"

	"coffer/internal/tpm2"
)

// swapToOrdinary removes coffer's counter (NVUndefine through a salted
// session, as on real hardware) and defines an ordinary 8-byte index at
// the same handle, which an attacker could write any value into.
func swapToOrdinary(t *testing.T, tp *tpm2.TPM, idx tpm2.Handle) tpm2.NVPublic {
	t.Helper()
	srk, srkPub, err := tp.CreatePrimaryECC(tpm2.RHOwner, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tp.FlushContext(srk) }()
	s, err := tp.StartSaltedSession(srk, srkPub, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tp.CloseSession(s) }()
	if err := tp.NVUndefine(idx, s.WithAuth(nil), tpm2.CounterPublic(idx)); err != nil {
		t.Fatal(err)
	}
	ord := tpm2.NVPublic{Index: idx, NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.NVAuthRead | tpm2.NVAuthWrite | tpm2.NVNoDA, DataSize: 8}
	if err := tp.DefineNVSpaceForTest(ord, nil); err != nil {
		t.Fatal(err)
	}
	return ord
}

func TestSwtpmNVCounterSwapRefused(t *testing.T) {
	for _, op := range []string{"Read", "Increment"} {
		t.Run(op, func(t *testing.T) {
			tp := tpm2.StartSwtpm(t).TPM()
			idx := tpm2.CofferNVIndex
			c := NewNVCounter(tp, idx, true)
			if _, err := c.Read(); err != nil {
				t.Fatal(err)
			}
			var ord tpm2.NVPublic
			c.afterCheck = func() {
				c.afterCheck = nil
				ord = swapToOrdinary(t, tp, idx)
			}
			var err error
			if op == "Read" {
				_, err = c.Read()
			} else {
				_, err = c.Increment()
			}
			if !errors.Is(err, tpm2.ErrForeignIndex) {
				t.Fatalf("%s after swap: %v, want tpm2.ErrForeignIndex", op, err)
			}
			pub, err := tp.NVReadPublic(idx)
			if err != nil || !pub.Equal(ord) {
				t.Fatalf("swapped index changed: %+v, %v", pub, err)
			}
			// And later calls see the foreign index at the check.
			if _, err := c.Read(); !errors.Is(err, tpm2.ErrForeignIndex) {
				t.Fatalf("next Read: %v", err)
			}
		})
	}
}

// TestSwtpmNVCounterBoundSession: the normal path (define, initial
// increment, Read/Increment) works through the bound session.
func TestSwtpmNVCounterBoundSession(t *testing.T) {
	tp := tpm2.StartSwtpm(t).TPM()
	c := NewNVCounter(tp, tpm2.CofferNVIndex, true)
	v, err := c.Read()
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 2; i++ {
		if n, err := c.Increment(); err != nil || n != v+i {
			t.Fatalf("Increment = %d, %v; want %d", n, err, v+i)
		}
	}
}
