package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/identity"
)

// weakKeys are the 14 small-order Ed25519 encodings (audit S1).
func weakKeys(t testing.TB) []ed25519.PublicKey {
	t.Helper()
	ff, z := strings.Repeat("ff", 30), strings.Repeat("00", 30)
	var out []ed25519.PublicKey
	for _, h := range []string{
		"01" + z + "00", "ec" + ff + "7f", "00" + z + "00", "00" + z + "80",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"01" + z + "80", "ec" + ff + "ff", "ed" + ff + "7f", "ed" + ff + "ff", "ee" + ff + "7f", "ee" + ff + "ff",
	} {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// ---- A1: small-order Ed25519 keys never enter team state ----

func TestWeakEd25519KeysRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	a, b := A.id.Sign, B.id.Sign
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	for i, k := range weakKeys(t) {
		cases := map[string]func() Entry{
			"genesis witness": func() Entry {
				g := w.genesis
				g.Witnesses = []ed25519.PublicKey{k}
				return mkEntry(KindGenesis, g.Marshal(), a, b)
			},
			"genesis node": func() Entry {
				g := w.genesis
				g.Nodes = []Node{{Key: k, Role: RoleLog, Addr: "l:1"}}
				return mkEntry(KindGenesis, g.Marshal(), a, b)
			},
			"genesis founder": func() Entry {
				g := w.genesis
				g.Founders[1].Public = identity.Public{Sign: k, Enc: B.pub.Enc}
				return mkEntry(KindGenesis, g.Marshal(), a, b)
			},
			"witness set": func() Entry {
				return witnessSet(st, []ed25519.PublicKey{w.wits[0].pub, k}, 1, A, A, B)
			},
			"node set": func() Entry {
				return mkEntry(KindNodeSet, NodeSet{Header: header(st, A), Nodes: []Node{{Key: k, Role: RoleLog, Addr: "l:1"}}}.Marshal(), a, b)
			},
			"member": func() Entry {
				return memberAdd(st, key{pub: identity.Public{Sign: k, Enc: B.pub.Enc}}, "weak", "eng", A, A, B)
			},
		}
		for name, mk := range cases {
			var err error
			if strings.HasPrefix(name, "genesis") {
				_, err = Apply(nil, mk())
			} else {
				_, err = Apply(st, mk())
			}
			if !errors.Is(err, ErrRule) {
				t.Errorf("weak key %d as %s: want ErrRule, got %v", i, name, err)
			}
		}
	}
}

// ---- A5: names ----

func TestBadNamesRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 4)
	A, B, m := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	for _, name := range []string{
		"", "a\x00b", "a\tb", "bob\u202e", "\u200bbob", "bob\u200d", "a\u2028b", "a\u2029b",
		"\ufeffbob", " bob", "bob ", "bob\u00a0",
	} {
		if _, err := Apply(st, memberAdd(st, m, name, "eng", A, A, B)); !errors.Is(err, ErrRule) {
			t.Errorf("member name %q: want ErrRule, got %v", name, err)
		}
		if _, err := Apply(st, scopeCreate(st, name, A, A, B)); !errors.Is(err, ErrRule) {
			t.Errorf("scope name %q: want ErrRule, got %v", name, err)
		}
	}
	for _, name := range []string{"Zoë", "名前", "bob smith"} {
		mustApply(t, st, memberAdd(st, m, name, "eng", A, A, B))
	}
}

func TestNamesUniqueUnderFolding(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 5)
	A, B, k, m, n := w.founders[0], w.founders[1], ks[2], ks[3], ks[4]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	st = mustApply(t, st, memberAdd(st, k, "ken", "eng", A, A, B))

	for _, name := range []string{"alice", "ALICE", "Bob", "KEN", "\u212aen"} { // U+212A KELVIN SIGN folds to k
		if _, err := Apply(st, memberAdd(st, m, name, "eng", A, A, B)); !errors.Is(err, ErrRule) {
			t.Errorf("member name %q: want ErrRule, got %v", name, err)
		}
	}
	for _, name := range []string{"ENG", "Ops"} {
		if _, err := Apply(st, scopeCreate(st, name, A, A, B)); !errors.Is(err, ErrRule) {
			t.Errorf("scope name %q: want ErrRule, got %v", name, err)
		}
	}
	// The same member in a second scope keeps its name.
	st = mustApply(t, st, memberAdd(st, k, "ken", "ops", A, A, B))
	// After the member leaves, the name is free again.
	st = mustApply(t, st, memberRemove(st, k, "eng", A, A, B))
	if _, err := Apply(st, memberAdd(st, n, "Ken", "eng", A, A, B)); !errors.Is(err, ErrRule) {
		t.Fatalf("name freed while still a member: %v", err)
	}
	st = mustApply(t, st, memberRemove(st, k, "ops", A, A, B))
	mustApply(t, st, memberAdd(st, n, "Ken", "eng", A, A, B))

	// Founders must differ too.
	g := w.genesis
	g.Founders[1].Name = "ALICE"
	if _, err := Apply(nil, mkEntry(KindGenesis, g.Marshal(), A.id.Sign, B.id.Sign)); !errors.Is(err, ErrRule) {
		t.Fatalf("founders with folded-equal names: %v", err)
	}
}

// ---- A6: X-Wing key validated on add ----

func TestInvalidXWingKeyRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 3)
	A, B, m := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	bad := bytes.Clone(m.pub.Enc)
	bad[0], bad[1] = 0xff, bad[1]|0x0f // first ML-KEM coefficient 0xfff >= q
	if _, err := identity.SealTo(bad, "i", []byte("x")); err == nil {
		t.Fatal("test premise: the key should not accept an encapsulation")
	}
	sub := key{pub: identity.Public{Sign: m.pub.Sign, Enc: bad}}
	if _, err := Apply(st, memberAdd(st, sub, "m", "eng", A, A, B)); !errors.Is(err, ErrRule) {
		t.Fatalf("member with invalid X-Wing key: %v", err)
	}
	g := w.genesis
	g.Founders[1].Public = identity.Public{Sign: B.pub.Sign, Enc: bad}
	if _, err := Apply(nil, mkEntry(KindGenesis, g.Marshal(), A.id.Sign, B.id.Sign)); !errors.Is(err, ErrRule) {
		t.Fatalf("founder with invalid X-Wing key: %v", err)
	}
	mustApply(t, st, memberAdd(st, m, "m", "eng", A, A, B))
}

// TestNamesUniqueInHandBuiltState: the name index is derived from Members,
// so a State built without Replay (a cache, a fixture) still refuses
// duplicate names.
func TestNamesUniqueInHandBuiltState(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 3)
	A, B, m := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	hand := *st // exported fields only, as a caller would rebuild it
	hand.names = nil
	if _, err := Apply(&hand, memberAdd(&hand, m, "Alice", "eng", A, A, B)); !errors.Is(err, ErrRule) {
		t.Fatalf("duplicate name in a hand-built state: %v", err)
	}
}
