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
	defines int
}

func newMultiNV() *multiNV { return &multiNV{idx: map[tpm2.Handle]*fakeNV{}, maxEver: 100} }

func (m *multiNV) NVReadPublic(idx tpm2.Handle) (tpm2.NVPublic, error) {
	if f, ok := m.idx[idx]; ok {
		return f.NVReadPublic(idx)
	}
	return tpm2.NVPublic{}, rcHandle1
}

func (m *multiNV) NVDefine(p tpm2.NVPublic, auth []byte) error {
	if _, ok := m.idx[p.Index]; ok {
		return &tpm2.RCError{Code: 0x14C}
	}
	f := &fakeNV{maxEver: m.maxEver}
	m.idx[p.Index] = f
	m.defines++
	return f.NVDefine(p, auth)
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

func owned(m *multiNV, idx tpm2.Handle, uid string) *NVCounter {
	return &NVCounter{tp: m, idx: idx, owner: OwnerTag(uid)}
}

// Each user owns one index, at their start slot when it is free, tagged
// with their owner tag; the users' counters are independent.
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
	if a == b || a != NVIndexStart("1000") || b != NVIndexStart("1001") || !InNVRange(a) {
		t.Fatalf("indices 0x%08X 0x%08X", uint32(a), uint32(b))
	}
	if got := m.idx[a].pub.AuthPolicy; string(got) != string(OwnerTag("1000")) {
		t.Fatal("index a does not carry user 1000's owner tag")
	}
	ca, cb := owned(m, a, "1000"), owned(m, b, "1001")
	vb, err := cb.Read()
	if err != nil || vb == 0 {
		t.Fatalf("b: %d %v", vb, err)
	}
	if _, err := ca.Increment(); err != nil {
		t.Fatal(err)
	}
	if v, _ := cb.Read(); v != vb {
		t.Fatal("user a's increment moved user b's counter")
	}
	// Another user's tag does not open an index.
	if _, err := owned(m, a, "1001").Read(); !errors.Is(err, tpm2.ErrForeignIndex) {
		t.Fatalf("user 1001 on 1000's index: %v", err)
	}
}

// Provisioning again (create twice, restore, a restart) finds and reuses
// the user's index: no new index is defined.
func TestProvisionNVReusesMine(t *testing.T) {
	m := newMultiNV()
	a, err := provisionNV(m, "1000")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		got, err := provisionNV(m, "1000")
		if err != nil || got != a {
			t.Fatalf("again: 0x%08X %v, want 0x%08X", uint32(got), err, uint32(a))
		}
	}
	if m.defines != 1 {
		t.Fatalf("%d indices defined, want 1", m.defines)
	}
	// "After a restart": a fresh search finds it.
	idx, mine, err := findNV(m, "1000")
	if err != nil || !mine || idx != a {
		t.Fatalf("find: 0x%08X %v %v", uint32(idx), mine, err)
	}
	if _, mine, _ := findNV(m, "2000"); mine {
		t.Fatal("another user found an index as theirs")
	}
}

// Another user's index (or a foreign one) at my start slot is skipped and
// not touched; my index is then found past it; the search wraps.
func TestProvisionNVSkipsOthers(t *testing.T) {
	m := newMultiNV()
	start := NVIndexStart("1000")
	other := &fakeNV{}
	op := ownedTemplate(start, OwnerTag("someone-else"))
	other.pub = &op
	m.idx[start] = other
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
	if idx, mine, err := findNV(m, "1000"); err != nil || !mine || idx != got {
		t.Fatalf("find past the other index: 0x%08X %v %v", uint32(idx), mine, err)
	}
	for _, c := range other.calls {
		if c != "ReadPublic" {
			t.Fatalf("the other user's index was touched: %q", other.calls)
		}
	}

	m2 := newMultiNV()
	last := NVIndexFirst + NVIndexCount - 1
	for idx := NVIndexStart("u"); idx <= last; idx++ {
		m2.idx[idx] = &fakeNV{pub: &tpm2.NVPublic{Index: idx}}
	}
	if got, err := provisionNV(m2, "u"); err != nil || got != NVIndexFirst {
		t.Fatalf("wrap: 0x%08X %v", uint32(got), err)
	}
}

// The counter for a header's index never defines it: a vanished index is
// gone.
func TestNVIndexFromHeaderNotRedefined(t *testing.T) {
	m := newMultiNV()
	idx, err := provisionNV(m, "1000")
	if err != nil {
		t.Fatal(err)
	}
	delete(m.idx, idx)
	if _, err := owned(m, idx, "1000").Read(); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("vanished index: %v", err)
	}
	if _, ok := m.idx[idx]; ok {
		t.Fatal("the index was redefined")
	}
}

// The user's counter (what the platform's unbound NV counter uses): gone
// while the user has no index, even with another user's index at the
// start slot (only its public area is read), and found, in use, after
// provisioning. Nothing is defined by the lookup.
func TestUserNVCounter(t *testing.T) {
	m := newMultiNV()
	if _, err := userNV(m, "1000"); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("no index: %v", err)
	}
	start := NVIndexStart("1000")
	other := &fakeNV{}
	op := ownedTemplate(start, OwnerTag("1001"))
	other.pub = &op
	m.idx[start] = other
	if _, err := userNV(m, "1000"); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("only another user's index: %v", err)
	}
	if m.defines != 0 {
		t.Fatal("the lookup defined an index")
	}
	idx, err := provisionNV(m, "1000")
	if err != nil {
		t.Fatal(err)
	}
	c, err := userNV(m, "1000")
	if err != nil || c.idx != idx {
		t.Fatalf("after provisioning: %v", err)
	}
	if v, err := c.Read(); err != nil || v == 0 {
		t.Fatalf("read: %d %v", v, err)
	}
	for _, call := range other.calls {
		if call != "ReadPublic" {
			t.Fatalf("the other user's index was touched: %q", other.calls)
		}
	}
}
