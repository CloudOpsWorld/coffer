package tpmhw

import (
	"errors"
	"strings"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

const testIdx = tpm2.CofferNVIndex

var (
	rcHandle1 = &tpm2.RCError{Code: 0x18B} // TPM_RC_HANDLE (handle 1)
	rcUninit  = &tpm2.RCError{Code: 0x14A} // TPM_RC_NV_UNINITIALIZED
	rcBadAuth = &tpm2.RCError{Code: 0x9A2} // TPM_RC_BAD_AUTH (session 1)
)

// fakeNV models one NV counter index the way a TPM does: undefined until
// defined; unwritten (unreadable) until the first increment, which starts
// it at the highest value any counter has had (maxEver).
type fakeNV struct {
	pub     *tpm2.NVPublic
	value   uint64
	maxEver uint64
	calls   []string
	onBound func()
}

func (f *fakeNV) NVReadPublic(idx tpm2.Handle) (tpm2.NVPublic, error) {
	f.calls = append(f.calls, "ReadPublic")
	if f.pub == nil || f.pub.Index != idx {
		return tpm2.NVPublic{}, rcHandle1
	}
	return *f.pub, nil
}

func (f *fakeNV) NVDefine(p tpm2.NVPublic, ownerAuth []byte) error {
	f.calls = append(f.calls, "Define")
	if f.pub != nil {
		return &tpm2.RCError{Code: 0x14C}
	}
	f.pub = &p
	return nil
}

// boundNV models the bound session: commands are refused (BAD_AUTH, as
// for a NO_DA index) unless the index the fake holds is exactly the public
// area the caller verified. onBound runs first (to swap the index between
// check and use).
func (f *fakeNV) boundNV() (nvBound, func(), error) {
	f.calls = append(f.calls, "Session")
	if f.onBound != nil {
		f.onBound()
	}
	return f, func() {}, nil
}

func (f *fakeNV) bindCheck(pub tpm2.NVPublic) error {
	if f.pub == nil || f.pub.Index != pub.Index {
		return rcHandle1
	}
	if !f.pub.Equal(pub) {
		return rcBadAuth
	}
	return nil
}

func (f *fakeNV) Increment(pub tpm2.NVPublic) error {
	f.calls = append(f.calls, "Increment")
	if err := f.bindCheck(pub); err != nil {
		return err
	}
	if !f.pub.Written() {
		f.pub.Attributes |= tpm2.NVWritten
		f.value = f.maxEver
	}
	f.value++
	if f.value > f.maxEver {
		f.maxEver = f.value
	}
	return nil
}

func (f *fakeNV) Read(pub tpm2.NVPublic) (uint64, error) {
	f.calls = append(f.calls, "Read")
	if err := f.bindCheck(pub); err != nil {
		return 0, err
	}
	if !f.pub.Written() {
		return 0, rcUninit
	}
	return f.value, nil
}

func (f *fakeNV) has(call string) bool {
	for _, c := range f.calls {
		if c == call {
			return true
		}
	}
	return false
}

func TestNVCounterProvisionsAndSteps(t *testing.T) {
	f := &fakeNV{maxEver: 41}
	c := newNVCounter(f, testIdx, true)
	if c.Strength() != hw.StrengthHardware {
		t.Fatal("strength")
	}
	v, err := c.Read()
	if err != nil {
		t.Fatal(err)
	}
	// Define + one initial increment: the chip's highest-ever count + 1.
	if v != 42 || !f.pub.Written() {
		t.Fatalf("first Read = %d, written %v", v, f.pub.Written())
	}
	for i := 0; i < 3; i++ {
		r, _ := c.Read()
		n, err := c.Increment()
		if err != nil || n != r+1 {
			t.Fatalf("Increment = %d, %v after Read %d", n, err, r)
		}
	}
}

func TestNVCounterFinishesInterruptedProvisioning(t *testing.T) {
	// Defined but never incremented (crash between define and the first
	// increment): both modes finish the increment, neither redefines.
	for _, provision := range []bool{true, false} {
		p := tpm2.CounterPublic(testIdx)
		f := &fakeNV{pub: &p, maxEver: 7}
		v, err := newNVCounter(f, testIdx, provision).Read()
		if err != nil || v != 8 {
			t.Fatalf("provision=%v: %d, %v", provision, v, err)
		}
		if f.has("Define") {
			t.Fatalf("provision=%v redefined", provision)
		}
	}
}

func TestNVCounterOpenNeverDefines(t *testing.T) {
	f := &fakeNV{}
	c := newNVCounter(f, testIdx, false)
	_, err := c.Read()
	if !errors.Is(err, ErrCounterGone) || !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Read: %v", err)
	}
	_, err = c.Increment()
	if !errors.Is(err, ErrCounterGone) {
		t.Fatalf("Increment: %v", err)
	}
	if f.has("Define") || f.has("Increment") {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestNVCounterVanishedAfterUseIsGone(t *testing.T) {
	// Even a provisioning counter does not redefine an index it has seen.
	f := &fakeNV{}
	c := newNVCounter(f, testIdx, true)
	if _, err := c.Read(); err != nil {
		t.Fatal(err)
	}
	f.pub = nil
	f.calls = nil
	if _, err := c.Read(); !errors.Is(err, ErrCounterGone) {
		t.Fatalf("Read after vanishing: %v", err)
	}
	if f.has("Define") {
		t.Fatal("redefined a vanished index")
	}
}

func TestNVCounterForeignIndex(t *testing.T) {
	foreign := []tpm2.NVPublic{
		{Index: testIdx, NameAlg: tpm2.AlgSHA256, Attributes: tpm2.NVTypeCounter | tpm2.NVAuthRead | tpm2.NVAuthWrite, DataSize: 8},                                             // DA
		{Index: testIdx, NameAlg: tpm2.AlgSHA256, Attributes: tpm2.NVAuthRead | tpm2.NVAuthWrite | tpm2.NVNoDA, DataSize: 8},                                                    // ordinary index
		{Index: testIdx, NameAlg: tpm2.AlgSHA256, Attributes: tpm2.NVTypeCounter | tpm2.NVAuthRead | tpm2.NVAuthWrite | tpm2.NVNoDA, DataSize: 16},                              // size
		{Index: testIdx, NameAlg: 0x0004, Attributes: tpm2.NVTypeCounter | tpm2.NVAuthRead | tpm2.NVAuthWrite | tpm2.NVNoDA, DataSize: 8},                                       // nameAlg
		{Index: testIdx, NameAlg: tpm2.AlgSHA256, Attributes: tpm2.NVTypeCounter | tpm2.NVAuthRead | tpm2.NVAuthWrite | tpm2.NVNoDA, DataSize: 8, AuthPolicy: make([]byte, 32)}, // policy
	}
	for i, p := range foreign {
		for _, provision := range []bool{true, false} {
			p := p
			f := &fakeNV{pub: &p}
			c := newNVCounter(f, testIdx, provision)
			if _, err := c.Read(); !errors.Is(err, tpm2.ErrForeignIndex) {
				t.Fatalf("%d/%v Read: %v", i, provision, err)
			}
			if _, err := c.Increment(); !errors.Is(err, tpm2.ErrForeignIndex) {
				t.Fatalf("%d/%v Increment: %v", i, provision, err)
			}
			for _, call := range f.calls {
				if call != "ReadPublic" {
					t.Fatalf("%d/%v: sent %s to a foreign index", i, provision, call)
				}
			}
		}
	}
}

func TestNVCounterIsNotLegacy(t *testing.T) {
	var c hw.Counter = newNVCounter(&fakeNV{}, testIdx, true)
	if _, ok := c.(hw.LegacyCounter); ok {
		t.Fatal("the NV counter must not implement hw.LegacyCounter")
	}
}

// TestNVCounterSwapBetweenCheckAndUse: an index swapped after the public
// area check (an ordinary index holding a lower value) is refused by the
// bound session, for Read and Increment alike.
func TestNVCounterSwapBetweenCheckAndUse(t *testing.T) {
	for _, op := range []string{"Read", "Increment"} {
		f := &fakeNV{maxEver: 100}
		c := newNVCounter(f, testIdx, true)
		if _, err := c.Read(); err != nil {
			t.Fatal(err)
		}
		f.onBound = func() {
			p := tpm2.NVPublic{Index: testIdx, NameAlg: tpm2.AlgSHA256,
				Attributes: tpm2.NVAuthRead | tpm2.NVAuthWrite | tpm2.NVNoDA | tpm2.NVWritten, DataSize: 8}
			f.pub, f.value = &p, 3
		}
		var err error
		if op == "Read" {
			_, err = c.Read()
		} else {
			_, err = c.Increment()
		}
		if !errors.Is(err, tpm2.ErrForeignIndex) {
			t.Fatalf("%s after swap: %v, want ErrForeignIndex", op, err)
		}
		// Audit D-04: the TPM decides DA counting from the index it holds,
		// not the one coffer checked, so a refusal may have counted.
		if !strings.Contains(err.Error(), "dictionary-attack") {
			t.Fatalf("%s after swap: %v does not say the refusal may count toward DA", op, err)
		}
		if f.value != 3 {
			t.Fatalf("%s changed the swapped index", op)
		}
	}
}

func TestNVCounterForeignSendsNoSession(t *testing.T) {
	p := tpm2.CounterPublic(testIdx)
	p.DataSize = 16
	f := &fakeNV{pub: &p}
	if _, err := newNVCounter(f, testIdx, true).Read(); !errors.Is(err, tpm2.ErrForeignIndex) {
		t.Fatal(err)
	}
	if f.has("Session") {
		t.Fatal("opened a session for a foreign index")
	}
}
