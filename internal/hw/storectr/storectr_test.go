package storectr

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"coffer/internal/hw"
)

// memStore is a Store in memory; bad makes Get fail as an unreadable
// store does.
type memStore struct {
	data  []byte
	found bool
	bad   bool
	aside [][]byte
}

func (m *memStore) Get() ([]byte, bool, error) {
	if m.bad {
		return nil, false, &UnreadableError{Family: "test", Why: "unreadable"}
	}
	return append([]byte(nil), m.data...), m.found, nil
}

func (m *memStore) Put(d []byte, _ bool) error {
	m.data, m.found = append([]byte(nil), d...), true
	return nil
}

func (m *memStore) MoveAside() (string, error) {
	if !m.found && !m.bad {
		return "", nil
	}
	m.aside = append(m.aside, m.data)
	m.data, m.found, m.bad = nil, false, false
	return "aside", nil
}

func v1(v uint64) []byte { return binary.BigEndian.AppendUint64([]byte(magicV1), v) }

func mustBind(t *testing.T, c *Counter, kind string) hw.Counter {
	t.Helper()
	b, ok := c.Bind(kind)
	if !ok {
		t.Fatalf("Bind(%q) refused", kind)
	}
	return b
}

func TestProvisionCreatesStoreWithID(t *testing.T) {
	st := &memStore{}
	c := New("dpapi", st, hw.StrengthSoftware)
	if _, err := c.InUse(); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("InUse of a missing store = %v, want ErrHardwareGone", err)
	}
	p, err := c.Provision()
	if err != nil {
		t.Fatal(err)
	}
	kind := hw.CounterKind(p)
	if !strings.HasPrefix(kind, "dpapi:") || len(kind) != len("dpapi:")+16 {
		t.Fatalf("provisioned kind %q, want dpapi:<16 hex>", kind)
	}
	if v, err := p.Read(); err != nil || v != 1 {
		t.Fatalf("Read after Provision = %d, %v; want 1", v, err)
	}
	if hw.CounterKind(c) != kind {
		t.Fatalf("unbound kind %q, want %q", hw.CounterKind(c), kind)
	}
	// Provision again reuses the store.
	p2, err := c.Provision()
	if err != nil || hw.CounterKind(p2) != kind {
		t.Fatalf("second Provision = %v, %v; want the same store", p2, err)
	}
	if n, err := mustBind(t, c, kind).Increment(); err != nil || n != 2 {
		t.Fatalf("bound Increment = %d, %v; want 2", n, err)
	}
	// A fresh store does not accept files from before store ids.
	if _, err := mustBind(t, c, "dpapi").Read(); !errors.Is(err, hw.ErrCounterReplaced) {
		t.Fatalf("bare-kind Read on a fresh store = %v, want ErrCounterReplaced", err)
	}
}

func TestLegacyStoreMigrates(t *testing.T) {
	st := &memStore{data: v1(7), found: true}
	c := New("dpapi", st, hw.StrengthSoftware)
	bare := mustBind(t, c, "dpapi")
	if v, err := bare.Read(); err != nil || v != 7 {
		t.Fatalf("bare Read of a v1 store = %d, %v; want 7", v, err)
	}
	if k := hw.CounterKind(bare); k != "dpapi" {
		t.Fatalf("kind before the upgrade %q, want dpapi", k)
	}
	if n, err := bare.Increment(); err != nil || n != 8 {
		t.Fatalf("Increment = %d, %v; want 8", n, err)
	}
	kind := hw.CounterKind(bare)
	if !strings.HasPrefix(kind, "dpapi:") {
		t.Fatalf("kind after the upgrade %q, want dpapi:<id>", kind)
	}
	// Both the old bare kind and the new id kind are this store.
	if v, err := bare.Read(); err != nil || v != 8 {
		t.Fatalf("bare Read after the upgrade = %d, %v; want 8", v, err)
	}
	if v, err := mustBind(t, c, kind).Read(); err != nil || v != 8 {
		t.Fatalf("id Read = %d, %v; want 8", v, err)
	}
	if _, err := mustBind(t, c, "dpapi:0000000000000000").Read(); !errors.Is(err, hw.ErrCounterReplaced) ||
		!errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("other id = %v, want ErrCounterReplaced and ErrHardwareGone", err)
	}
}

func TestReplaceStore(t *testing.T) {
	st := &memStore{}
	c := New("keychain", st, hw.StrengthSoftware)
	p, err := c.Provision()
	if err != nil {
		t.Fatal(err)
	}
	old := hw.CounterKind(p)
	st.bad = true
	if _, err := c.Provision(); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Provision over an unreadable store = %v, want ErrHardwareGone", err)
	}
	if _, err := p.Read(); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("Read of an unreadable store = %v", err)
	}
	if _, err := p.(hw.ReplaceableCounter).ReplaceStore(); err == nil {
		t.Fatal("a bound counter replaced the store")
	}
	aside, err := c.ReplaceStore()
	if err != nil || aside == "" || len(st.aside) != 1 {
		t.Fatalf("ReplaceStore = %q, %v (aside %d)", aside, err, len(st.aside))
	}
	np, err := c.Provision()
	if err != nil {
		t.Fatal(err)
	}
	if k := hw.CounterKind(np); k == old || !strings.HasPrefix(k, "keychain:") {
		t.Fatalf("new store kind %q (old %q), want a new id", k, old)
	}
	if v, err := np.Read(); err != nil || v != 1 {
		t.Fatalf("new store value %d, %v; want 1", v, err)
	}
	if _, err := mustBind(t, c, old).Read(); !errors.Is(err, hw.ErrCounterReplaced) {
		t.Fatalf("old id after the replacement = %v, want ErrCounterReplaced", err)
	}
}

func TestBoundNeverCreates(t *testing.T) {
	st := &memStore{}
	c := New("dpapi", st, hw.StrengthSoftware)
	b := mustBind(t, c, "dpapi:0123456789abcdef")
	if _, err := b.Increment(); !errors.Is(err, hw.ErrHardwareGone) {
		t.Fatalf("bound Increment of a missing store = %v, want ErrHardwareGone", err)
	}
	if st.found {
		t.Fatal("a bound counter created the store")
	}
	for _, k := range []string{"dpapi:0123", "dpapi:0123456789ABCDEF", "dpapi:0123456789abcdeg", "tpm-nv:0x01ac0000", ""} {
		if _, ok := c.Bind(k); ok {
			t.Errorf("Bind(%q) accepted", k)
		}
	}
}

func TestBadContentRefused(t *testing.T) {
	for _, d := range [][]byte{[]byte("junk"), append(v1(3), 0), append([]byte(magicV2), make([]byte, idLen+1+7)...)} {
		c := New("dpapi", &memStore{data: d, found: true}, hw.StrengthSoftware)
		if _, err := c.Read(); !errors.Is(err, hw.ErrHardwareGone) {
			t.Errorf("Read of %q = %v, want an unreadable error", d, err)
		}
	}
	bad := encode(state{v2: true, value: 3})
	bad[len(magicV2)+idLen] = 0x80 // unknown flag
	if _, err := New("dpapi", &memStore{data: bad, found: true}, hw.StrengthSoftware).Read(); err == nil {
		t.Error("unknown flag accepted")
	}
}
