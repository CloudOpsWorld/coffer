package groupkey

import (
	"bytes"
	"crypto/rand"
	"errors"
	"maps"
	"strings"
	"testing"

	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

var (
	testTeam  = [16]byte{0x7e, 1}
	testGroup = [16]byte{0x6f, 1}
	testScope = "ops"
)

func newID(t testing.TB) *identity.Identity {
	t.Helper()
	id, err := identity.New(testTeam)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Wipe)
	return id
}

func kid(id *identity.Identity) [32]byte { return wire.KeyID(id.Public().Sign) }

// world: m1, m2 and m3 are members of scope ops; m1 and m2 are in the
// group, m3 is not.
type world struct {
	m1, m2, m3 *identity.Identity
	st         *teamlog.State
}

func newWorld(t testing.TB) *world {
	t.Helper()
	w := &world{m1: newID(t), m2: newID(t), m3: newID(t)}
	st := &teamlog.State{
		TeamID:     testTeam,
		Members:    map[[32]byte]teamlog.Member{},
		TeamAdmins: map[[32]byte]bool{},
		Scopes:     map[string]map[[32]byte]bool{testScope: {}},
		Groups:     map[[16]byte]teamlog.Group{},
	}
	for i, id := range []*identity.Identity{w.m1, w.m2, w.m3} {
		st.Members[kid(id)] = teamlog.Member{Public: id.Public(), Name: string(rune('a' + i)), Scopes: []string{testScope}}
	}
	st.Groups[testGroup] = teamlog.Group{
		ID: testGroup, Scope: testScope, Name: "oncall",
		Members: map[[32]byte]bool{kid(w.m1): true, kid(w.m2): true},
	}
	w.st = st
	return w
}

// withGroup returns a clone of st with the group changed by f (on a copy of
// its member map, P3-17).
func withGroup(st *teamlog.State, id [16]byte, f func(g *teamlog.Group)) *teamlog.State {
	n := st.Clone()
	g := n.Groups[id]
	g.Members = maps.Clone(g.Members)
	f(&g)
	n.Groups[id] = g
	return n
}

// signKey signs any key body as id.
func signKey(id *identity.Identity, k Key) wire.Signed {
	return wire.Sign(id.Sign, DomainKey, k.Marshal())
}

func mustNew(t testing.TB, st *teamlog.State, me *identity.Identity) (wire.Signed, *Private) {
	t.Helper()
	s, p, err := New(st, testGroup, me, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Wipe)
	return s, p
}

func TestKeyRoundTrip(t *testing.T) {
	w := newWorld(t)
	s, p := mustNew(t, w.st, w.m1)
	if s.Domain != DomainKey {
		t.Fatalf("domain %q", s.Domain)
	}
	k, err := VerifyKey(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	if k.TeamID != testTeam || k.GroupID != testGroup || k.Rekey != 0 || k.Class != ClassMember ||
		k.Generator != kid(w.m1) || len(k.Public) != xwing.PublicKeySize {
		t.Fatalf("key %+v", k)
	}
	if pk := p.Key(); !bytes.Equal(pk.Public, k.Public) || pk.Hash() != k.Hash() {
		t.Fatal("Private.Key differs from the verified key")
	}
	if got := len(s.Marshal()); got != MaxSignedKey {
		t.Fatalf("signed key %d bytes, MaxSignedKey %d", got, MaxSignedKey)
	}

	for _, m := range []*identity.Identity{w.m1, w.m2} {
		ws, err := NewWrap(p, w.m1, m.Public())
		if err != nil {
			t.Fatal(err)
		}
		if got := len(ws.Marshal()); got != MaxSignedWrap {
			t.Fatalf("signed wrap %d bytes, MaxSignedWrap %d", got, MaxSignedWrap)
		}
		wr, err := VerifyWrap(w.st, k, ws)
		if err != nil {
			t.Fatal(err)
		}
		if wr.Member != kid(m) || wr.Wrapper != kid(w.m1) || wr.KeyHash != k.Hash() {
			t.Fatalf("wrap %+v", wr)
		}
		mp, err := OpenWrap(k, wr, m)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(mp.Key().Public, k.Public) {
			t.Fatal("opened key differs")
		}
		sealed, err := identity.SealTo(k.Public, "grant-share", []byte("share"))
		if err != nil {
			t.Fatal(err)
		}
		got, err := mp.Open("grant-share", sealed)
		if err != nil || string(got) != "share" {
			t.Fatalf("Open: %q %v", got, err)
		}
		mp.Wipe()
		if _, err := mp.Open("grant-share", sealed); err == nil {
			t.Fatal("a wiped key opened a seal")
		}
		// Another member cannot open this member's wrap.
		other := w.m2
		if m == w.m2 {
			other = w.m1
		}
		if _, err := OpenWrap(k, wr, other); !errors.Is(err, ErrNotMember) {
			t.Fatalf("other member's wrap: %v", err)
		}
	}
}

func TestNewRefuses(t *testing.T) {
	w := newWorld(t)
	if _, _, err := New(w.st, testGroup, w.m3, rand.Reader); !errors.Is(err, ErrNotMember) {
		t.Fatalf("non-member: %v", err)
	}
	if _, _, err := New(w.st, [16]byte{9}, w.m1, rand.Reader); !errors.Is(err, ErrNotMember) {
		t.Fatalf("no group: %v", err)
	}
	if _, _, err := New(w.st, testGroup, w.m1, bytes.NewReader(make([]byte, 31))); err == nil {
		t.Fatal("short randomness accepted")
	}
	rk := withGroup(w.st, testGroup, func(g *teamlog.Group) { g.Rekey = 7 })
	s, _ := mustNew(t, rk, w.m1)
	k, err := VerifyKey(rk, s)
	if err != nil || k.Rekey != 7 {
		t.Fatalf("rekey 7: %+v %v", k, err)
	}
}

func TestVerifyKeyRefuses(t *testing.T) {
	w := newWorld(t)
	good, _ := mustNew(t, w.st, w.m1)
	k, err := VerifyKey(w.st, good)
	if err != nil {
		t.Fatal(err)
	}
	mod := func(f func(k *Key)) Key {
		c := k
		c.Public = bytes.Clone(k.Public)
		f(&c)
		return c
	}
	removed := withGroup(w.st, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(w.m1)); g.Rekey++ })
	deleted := withGroup(w.st, testGroup, func(g *teamlog.Group) { g.Deleted = true; g.Members = nil })
	otherGroup := [16]byte{0x6f, 2}
	twoGroups := w.st.Clone()
	twoGroups.Groups[otherGroup] = teamlog.Group{ID: otherGroup, Scope: testScope, Name: "other",
		Members: map[[32]byte]bool{kid(w.m2): true}}
	otherTeam := w.st.Clone()
	otherTeam.TeamID = [16]byte{0x7e, 2}

	cases := []struct {
		name string
		st   *teamlog.State
		s    wire.Signed
		want error
	}{
		{"signer not in the group", w.st, signKey(w.m3, mod(func(k *Key) { k.Generator = kid(w.m3) })), ErrNotMember},
		{"signer removed", removed, good, ErrNotMember},
		{"signer is not the generator", w.st, signKey(w.m2, k), ErrMalformed},
		{"rekey above the state's", w.st, signKey(w.m1, mod(func(k *Key) { k.Rekey = 1 })), ErrStale},
		{"another team", otherTeam, good, ErrMalformed},
		{"another group", twoGroups, signKey(w.m1, mod(func(k *Key) { k.GroupID = otherGroup })), ErrNotMember},
		{"class top", w.st, signKey(w.m1, mod(func(k *Key) { k.Class = ClassTop })), ErrNotImplemented},
		{"class 3", w.st, signKey(w.m1, mod(func(k *Key) { k.Class = 3 })), ErrMalformed},
		{"class 0", w.st, signKey(w.m1, mod(func(k *Key) { k.Class = 0 })), ErrMalformed},
		{"1215-byte public key", w.st, signKey(w.m1, mod(func(k *Key) { k.Public = k.Public[:1215] })), ErrMalformed},
		{"public key refusing encapsulation", w.st, signKey(w.m1, mod(func(k *Key) {
			for i := range 384 { // the first ML-KEM polynomial: every coefficient 0xfff
				k.Public[i] = 0xff
			}
		})), ErrMalformed},
		{"deleted group", deleted, good, ErrNotMember},
		{"wrong domain", w.st, wire.Sign(w.m1.Sign, DomainWrap, good.Body), ErrMalformed},
		{"bad signature", w.st, func() wire.Signed { c := good; c.Sig = bytes.Clone(c.Sig); c.Sig[0] ^= 1; return c }(), ErrMalformed},
		{"trailing byte", w.st, wire.Sign(w.m1.Sign, DomainKey, append(bytes.Clone(good.Body), 0)), ErrMalformed},
	}
	for _, c := range cases {
		if _, err := VerifyKey(c.st, c.s); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := VerifyKey(nil, good); err == nil {
		t.Error("nil state accepted")
	}
}

// recordWipes swaps the wipe hook for one that records each slice and its
// contents before wiping it.
type wiped struct{ slice, before []byte }

func recordWipes(t *testing.T) *[]wiped {
	t.Helper()
	var got []wiped
	old := wipe
	wipe = func(b []byte) {
		got = append(got, wiped{b, bytes.Clone(b)})
		secmem.Wipe(b)
	}
	t.Cleanup(func() { wipe = old })
	return &got
}

func TestWrapMismatch(t *testing.T) {
	w := newWorld(t)
	s, _ := mustNew(t, w.st, w.m1)
	k, err := VerifyKey(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	bogus := bytes.Repeat([]byte{0x5a}, xwing.SeedSize)
	fake := &Private{seed: bytes.Clone(bogus), key: k}
	ws, err := NewWrap(fake, w.m1, w.m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	wr, err := VerifyWrap(w.st, k, ws) // signatures only attribute wraps
	if err != nil {
		t.Fatal(err)
	}
	rec := recordWipes(t)
	p, err := OpenWrap(k, wr, w.m2)
	if !errors.Is(err, ErrKeyMismatch) || p != nil {
		t.Fatalf("OpenWrap: %v %v, want ErrKeyMismatch", p, err)
	}
	found := false
	for _, r := range *rec {
		if bytes.Equal(r.before, bogus) {
			found = true
			if !bytes.Equal(r.slice, make([]byte, len(r.slice))) {
				t.Fatal("the opened seed was not wiped")
			}
		}
	}
	if !found {
		t.Fatal("the opened seed never went through wipe")
	}

	// A wrap sealing 33 bytes is refused and wiped too.
	long := append(bytes.Clone(bogus), 1)
	info := wrapInfo(k, kid(w.m2))
	sealed, err := identity.SealTo(w.m2.Public().Enc, info, long)
	if err != nil {
		t.Fatal(err)
	}
	wr.Sealed = sealed
	*rec = nil
	if _, err := OpenWrap(k, wr, w.m2); !errors.Is(err, ErrMalformed) {
		t.Fatalf("33-byte seed: %v", err)
	}
	if len(*rec) == 0 || !bytes.Equal((*rec)[0].before, long) {
		t.Fatal("the 33-byte seed was not wiped")
	}
}

func TestPrivateWipe(t *testing.T) {
	w := newWorld(t)
	_, p := mustNew(t, w.st, w.m1)
	rec := recordWipes(t)
	seed := p.seed
	p.Wipe()
	if len(*rec) != 1 || !bytes.Equal(seed, make([]byte, len(seed))) {
		t.Fatal("Private.Wipe did not wipe the seed through the hook")
	}
	p.Wipe() // idempotent
	var nilP *Private
	nilP.Wipe()
	if _, err := NewWrap(p, w.m1, w.m2.Public()); err == nil {
		t.Fatal("a wiped key wrapped")
	}
}

func TestWrapForNonMember(t *testing.T) {
	w := newWorld(t)
	s, p := mustNew(t, w.st, w.m1)
	k, err := VerifyKey(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := NewWrap(p, w.m1, w.m3.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWrap(w.st, k, ws); !errors.Is(err, ErrNotMember) {
		t.Fatalf("wrap for a non-member: %v", err)
	}
}

func TestVerifyWrapRefuses(t *testing.T) {
	w := newWorld(t)
	s, p := mustNew(t, w.st, w.m1)
	k, err := VerifyKey(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	good, err := NewWrap(p, w.m1, w.m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	gw, err := UnmarshalWrap(good.Body)
	if err != nil {
		t.Fatal(err)
	}
	signWrap := func(id *identity.Identity, f func(x *Wrap)) wire.Signed {
		c := gw
		c.Sealed = bytes.Clone(gw.Sealed)
		f(&c)
		return wire.Sign(id.Sign, DomainWrap, c.Marshal())
	}
	k2 := k
	k2.Rekey = 1
	removed := withGroup(w.st, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(w.m1)); g.Rekey++ })
	cases := []struct {
		name string
		st   *teamlog.State
		k    Key
		s    wire.Signed
		want error
	}{
		{"wrapper not in group", w.st, k, signWrap(w.m3, func(x *Wrap) { x.Wrapper = kid(w.m3) }), ErrNotMember},
		{"wrapper removed", removed, k, good, ErrNotMember},
		{"signer is not the wrapper", w.st, k, signWrap(w.m2, func(*Wrap) {}), ErrMalformed},
		{"another team", w.st, k, signWrap(w.m1, func(x *Wrap) { x.TeamID[0] ^= 1 }), ErrMalformed},
		{"another group", w.st, k, signWrap(w.m1, func(x *Wrap) { x.GroupID[0] ^= 1 }), ErrMalformed},
		{"another rekey", w.st, k, signWrap(w.m1, func(x *Wrap) { x.Rekey = 1 }), ErrMalformed},
		{"another key hash", w.st, k, signWrap(w.m1, func(x *Wrap) { x.KeyHash[0] ^= 1 }), ErrMalformed},
		{"key above the state's rekey", w.st, k2, signWrap(w.m1, func(x *Wrap) { x.Rekey = 1; x.KeyHash = k2.Hash() }), ErrStale},
		{"wrong domain", w.st, k, wire.Sign(w.m1.Sign, DomainKey, good.Body), ErrMalformed},
		{"bad signature", w.st, k, func() wire.Signed { c := good; c.Sig = bytes.Clone(c.Sig); c.Sig[1] ^= 1; return c }(), ErrMalformed},
		{"short sealed", w.st, k, signWrap(w.m1, func(x *Wrap) { x.Sealed = x.Sealed[:len(x.Sealed)-1] }), ErrMalformed},
	}
	for _, c := range cases {
		if _, err := VerifyWrap(c.st, c.k, c.s); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := VerifyWrap(nil, k, good); err == nil {
		t.Error("nil state accepted")
	}
}

// TestWrapBoundToKey: a wrap opens only against the key it names, because
// its seal's info carries the key's team, group, rekey and hash.
func TestWrapBoundToKey(t *testing.T) {
	w := newWorld(t)
	s, p := mustNew(t, w.st, w.m1)
	k, err := VerifyKey(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := NewWrap(p, w.m1, w.m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	wr, err := UnmarshalWrap(ws.Body)
	if err != nil {
		t.Fatal(err)
	}
	// A wrap whose fields were relabelled to another key does not open.
	k2 := k
	k2.Rekey = 3
	wr2 := wr
	wr2.Rekey, wr2.KeyHash = 3, k2.Hash()
	if _, err := OpenWrap(k2, wr2, w.m2); !errors.Is(err, identity.ErrOpen) {
		t.Fatalf("relabelled wrap: %v", err)
	}
	// A wrap that disagrees with the key is refused before opening.
	if _, err := OpenWrap(k2, wr, w.m2); !errors.Is(err, ErrMalformed) {
		t.Fatalf("wrap of another key: %v", err)
	}
}

func TestMarshalStrict(t *testing.T) {
	w := newWorld(t)
	s, p := mustNew(t, w.st, w.m1)
	k, err := UnmarshalKey(s.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.Marshal(), s.Body) {
		t.Fatal("key does not re-encode")
	}
	for _, n := range []int{0, 1, len(s.Body) - 1} {
		if _, err := UnmarshalKey(s.Body[:n]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("key truncated to %d: %v", n, err)
		}
	}
	if _, err := UnmarshalKey(append(bytes.Clone(s.Body), 0)); !errors.Is(err, ErrMalformed) {
		t.Fatal("key with a trailing byte accepted")
	}
	ws, err := NewWrap(p, w.m1, w.m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	wr, err := UnmarshalWrap(ws.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wr.Marshal(), ws.Body) {
		t.Fatal("wrap does not re-encode")
	}
	for _, n := range []int{0, 1, len(ws.Body) - 1} {
		if _, err := UnmarshalWrap(ws.Body[:n]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("wrap truncated to %d: %v", n, err)
		}
	}
	if _, err := UnmarshalWrap(append(bytes.Clone(ws.Body), 0)); !errors.Is(err, ErrMalformed) {
		t.Fatal("wrap with a trailing byte accepted")
	}
	h := k.Hash()
	k.Rekey++
	if k.Hash() == h {
		t.Fatal("hash ignores the rekey")
	}
}

// TestReviewMinors covers the branches the Task 3 review asked for.
func TestReviewMinors(t *testing.T) {
	w := newWorld(t)
	s, p := mustNew(t, w.st, w.m1)
	k, err := VerifyKey(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	good, err := NewWrap(p, w.m1, w.m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	gw, err := UnmarshalWrap(good.Body)
	if err != nil {
		t.Fatal(err)
	}
	// relabel returns k changed by f and a wrap signed by m1 that names it,
	// so sameKey passes and the later check is the one reached.
	relabel := func(f func(k *Key)) (Key, wire.Signed) {
		k2 := k
		k2.Public = bytes.Clone(k.Public)
		f(&k2)
		x := gw
		x.TeamID, x.GroupID, x.Rekey, x.KeyHash = k2.TeamID, k2.GroupID, k2.Rekey, k2.Hash()
		return k2, wire.Sign(w.m1.Sign, DomainWrap, x.Marshal())
	}

	t.Run("VerifyWrap another team", func(t *testing.T) {
		k2, ws := relabel(func(k *Key) { k.TeamID[0] ^= 1 })
		_, err := VerifyWrap(w.st, k2, ws)
		if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "another team") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("VerifyWrap unknown group", func(t *testing.T) {
		k2, ws := relabel(func(k *Key) { k.GroupID = [16]byte{0x6f, 9} })
		if _, err := VerifyWrap(w.st, k2, ws); !errors.Is(err, ErrNotMember) || !strings.Contains(err.Error(), "no live group") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("VerifyWrap deleted group", func(t *testing.T) {
		deleted := withGroup(w.st, testGroup, func(g *teamlog.Group) { g.Deleted = true; g.Members = nil })
		if _, err := VerifyWrap(deleted, k, good); !errors.Is(err, ErrNotMember) || !strings.Contains(err.Error(), "no live group") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("New wipes the seed on short randomness", func(t *testing.T) {
		rec := recordWipes(t)
		short := bytes.Repeat([]byte{0xab}, xwing.SeedSize-1)
		if _, _, err := New(w.st, testGroup, w.m1, bytes.NewReader(short)); err == nil {
			t.Fatal("short randomness accepted")
		}
		if len(*rec) != 1 {
			t.Fatalf("%d wipes, want 1", len(*rec))
		}
		r := (*rec)[0]
		if len(r.slice) != xwing.SeedSize || !bytes.Equal(r.before[:len(short)], short) ||
			!bytes.Equal(r.slice, make([]byte, xwing.SeedSize)) {
			t.Fatal("the partly read seed was not wiped")
		}
	})
	t.Run("VerifyKey wipes its trial shared secret", func(t *testing.T) {
		rec := recordWipes(t)
		if _, err := VerifyKey(w.st, s); err != nil {
			t.Fatal(err)
		}
		if len(*rec) != 1 {
			t.Fatalf("%d wipes, want 1", len(*rec))
		}
		r := (*rec)[0]
		if len(r.slice) != xwing.SharedSecretSize || bytes.Equal(r.before, make([]byte, len(r.before))) ||
			!bytes.Equal(r.slice, make([]byte, len(r.slice))) {
			t.Fatal("the trial shared secret was not wiped")
		}
	})
	t.Run("New with an identity of another team", func(t *testing.T) {
		other, err := identity.New([16]byte{0x7e, 2})
		if err != nil {
			t.Fatal(err)
		}
		defer other.Wipe()
		if _, _, err := New(w.st, testGroup, other, rand.Reader); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("nil Private", func(t *testing.T) {
		var np *Private
		if k := np.Key(); k.Public != nil || k.Rekey != 0 {
			t.Fatal("nil Private has a key")
		}
	})
}

// TestPrivateWipeWith: WipeWith zeroes the seed through the given func,
// once (a second call and a nil Private are no-ops), and the private key
// no longer opens.
func TestPrivateWipeWith(t *testing.T) {
	w := newWorld(t)
	_, p := mustNew(t, w.st, w.m1)
	var got [][]byte
	rec := func(b []byte) { secmem.Wipe(b); got = append(got, b) }
	p.WipeWith(rec)
	p.WipeWith(rec)
	(*Private)(nil).WipeWith(rec)
	if len(got) != 1 || !bytes.Equal(got[0], make([]byte, len(got[0]))) || len(got[0]) == 0 {
		t.Fatalf("wipes: %d %x", len(got), got)
	}
	if _, err := p.Open("x", make([]byte, 64)); err == nil {
		t.Fatal("a wiped private key opened")
	}
}

// TestPinnedKey (T8-1): an older key whose generator left the group is
// accepted by VerifyPinnedKey only at its pinned hash and below the
// group's current re-key count; me's wrap of it by a wrapper who left
// opens through VerifyPinnedWrap; a forged wrap (another seed, by anyone)
// does not open.
func TestPinnedKey(t *testing.T) {
	w := newWorld(t)
	s, p := mustNew(t, w.st, w.m1) // rekey 0, generator m1
	k, err := VerifyKey(w.st, s)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := NewWrap(p, w.m1, w.m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	// m1 leaves: the group re-keys to 1.
	left := withGroup(w.st, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(w.m1)); g.Rekey = 1 })
	if _, err := VerifyKey(left, s); !errors.Is(err, ErrNotMember) {
		t.Fatalf("VerifyKey after the generator left: %v", err)
	}
	pk, err := VerifyPinnedKey(left, s, k.Hash())
	if err != nil || pk.Hash() != k.Hash() {
		t.Fatalf("VerifyPinnedKey: %v", err)
	}
	if _, err := VerifyPinnedKey(left, s, [32]byte{1}); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("another pinned hash: %v", err)
	}
	if _, err := VerifyPinnedKey(w.st, s, k.Hash()); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("a pinned key at the current re-key count: %v", err)
	}
	// A body changed under its pinned hash is refused; a key with a bad
	// signature by a generator still in the team too.
	bad := s
	bad.Body = append([]byte{}, s.Body...)
	bad.Body[len(bad.Body)-40] ^= 1
	if _, err := VerifyPinnedKey(left, bad, k.Hash()); err == nil {
		t.Fatal("a changed key body passed")
	}
	badSig := s
	badSig.Sig = append([]byte{}, s.Sig...)
	badSig.Sig[0] ^= 1
	if _, err := VerifyPinnedKey(left, badSig, k.Hash()); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a bad signature: %v", err)
	}
	if _, err := VerifyWrap(left, pk, ws); !errors.Is(err, ErrNotMember) {
		t.Fatalf("VerifyWrap by a wrapper who left: %v", err)
	}
	wr, err := VerifyPinnedWrap(left, pk, ws, kid(w.m2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPinnedWrap(left, pk, ws, kid(w.m3)); !errors.Is(err, ErrNotMember) {
		t.Fatalf("another member's wrap: %v", err)
	}
	// Its own bound: at the group's current rekey a pinned wrap is
	// refused (the current key's wraps need VerifyWrap).
	if _, err := VerifyPinnedWrap(w.st, k, ws, kid(w.m2)); !errors.Is(err, ErrNotPinned) {
		t.Fatalf("a pinned wrap of the current key: %v", err)
	}
	op, err := OpenWrap(pk, wr, w.m2)
	if err != nil {
		t.Fatal(err)
	}
	op.Wipe()

	// A forged wrap: m3 (outside the group) seals another seed to m2
	// under the pinned key.
	fake := &Private{seed: bytes.Repeat([]byte{0x5a}, xwing.SeedSize), key: pk}
	fs, err := NewWrap(fake, w.m3, w.m2.Public())
	if err != nil {
		t.Fatal(err)
	}
	fw, err := VerifyPinnedWrap(left, pk, fs, kid(w.m2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWrap(pk, fw, w.m2); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("a forged wrap opened: %v", err)
	}
}
