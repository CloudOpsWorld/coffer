package tpmhw

import (
	"errors"
	"testing"

	"coffer/internal/hw"
	"coffer/internal/tpm2"
)

// multiNV is several fakeNV indices on one TPM.
type multiNV struct {
	idx     map[tpm2.Handle]*fakeNV
	maxEver uint64
	defined []tpm2.Handle
}

func newMultiNV() *multiNV { return &multiNV{idx: map[tpm2.Handle]*fakeNV{}, maxEver: 100} }

func (m *multiNV) NVReadPublic(idx tpm2.Handle) (tpm2.NVPublic, error) {
	if f, ok := m.idx[idx]; ok {
		return f.NVReadPublic(idx)
	}
	return tpm2.NVPublic{}, rcHandle1
}

func (m *multiNV) NVDefineCounter(idx tpm2.Handle, auth []byte) error {
	if _, ok := m.idx[idx]; ok {
		return &tpm2.RCError{Code: 0x14C}
	}
	f := &fakeNV{maxEver: m.maxEver}
	m.idx[idx] = f
	m.defined = append(m.defined, idx)
	return f.NVDefineCounter(idx, auth)
}

func (m *multiNV) boundNV() (nvBound, func(), error) { return multiBound{m}, func() {}, nil }

type multiBound struct{ m *multiNV }

func (b multiBound) get(pub tpm2.NVPublic) (*fakeNV, error) {
	f, ok := b.m.idx[pub.Index]
	if !ok {
		return nil, rcHandle1
	}
	return f, nil
}

func (b multiBound) Increment(pub tpm2.NVPublic) error {
	f, err := b.get(pub)
	if err != nil {
		return err
	}
	return f.Increment(pub)
}

func (b multiBound) Read(pub tpm2.NVPublic) (uint64, error) {
	f, err := b.get(pub)
	if err != nil {
		return 0, err
	}
	return f.Read(pub)
}

// Two users get different indices (their start slots differ), each in
// coffer's block, defined with coffer's template and written.
func TestProvisionNVPerUser(t *testing.T) {
	m := newMultiNV()
	a, err := provisionNV(m, "1000")
	if err != nil {
		t.Fatal(err)
	}
	b, err := provisionNV(m, "1001")
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !InNVRange(a) || !InNVRange(b) {
		t.Fatalf("indices 0x%08X 0x%08X", uint32(a), uint32(b))
	}
	if a != NVIndexStart("1000") || b != NVIndexStart("1001") {
		t.Fatalf("not at the users' start slots: 0x%08X 0x%08X", uint32(a), uint32(b))
	}
	for _, idx := range []tpm2.Handle{a, b} {
		v, err := newNVCounter(m, idx, false).Read()
		if err != nil || v == 0 {
			t.Fatalf("index 0x%08X: %d %v", uint32(idx), v, err)
		}
	}
	// Each user's counter steps alone.
	ca, cb := newNVCounter(m, a, false), newNVCounter(m, b, false)
	vb, _ := cb.Read()
	if _, err := ca.Increment(); err != nil {
		t.Fatal(err)
	}
	if v, _ := cb.Read(); v != vb {
		t.Fatal("user a's increment moved user b's counter")
	}
}

// An occupied slot (anyone's index, coffer's template or not) is skipped
// and not touched; the search wraps within the block.
func TestProvisionNVSkipsOccupied(t *testing.T) {
	m := newMultiNV()
	start := NVIndexStart("1000")
	foreign := &fakeNV{}
	foreign.pub = &tpm2.NVPublic{Index: start, NameAlg: 0x000B, Attributes: 0x1234}
	m.idx[start] = foreign
	got, err := provisionNV(m, "1000")
	if err != nil {
		t.Fatal(err)
	}
	want := start + 1
	if start == NVIndexFirst+NVIndexCount-1 {
		want = NVIndexFirst
	}
	if got != want {
		t.Fatalf("got 0x%08X, want the next slot 0x%08X", uint32(got), uint32(want))
	}
	if len(foreign.calls) != 1 || foreign.calls[0] != "ReadPublic" {
		t.Fatalf("the occupied index was touched: %q", foreign.calls)
	}

	// Wrap: the last slot of the block occupied, the search continues at
	// the first.
	m2 := newMultiNV()
	last := NVIndexFirst + NVIndexCount - 1
	for idx := NVIndexStart("u"); idx <= last; idx++ {
		m2.idx[idx] = &fakeNV{pub: &tpm2.NVPublic{Index: idx}}
	}
	if got, err := provisionNV(m2, "u"); err != nil || got != NVIndexFirst {
		t.Fatalf("wrap: 0x%08X %v", uint32(got), err)
	}
}

// A provisioned index that later vanishes is gone, never redefined, by the
// non-provisioning counter the vault uses for the header's index.
func TestNVIndexFromHeaderNotRedefined(t *testing.T) {
	m := newMultiNV()
	idx, err := provisionNV(m, "1000")
	if err != nil {
		t.Fatal(err)
	}
	delete(m.idx, idx)
	_, err = newNVCounter(m, idx, false).Read()
	if !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("vanished index: %v", err)
	}
	if _, ok := m.idx[idx]; ok {
		t.Fatal("the index was redefined")
	}
}
