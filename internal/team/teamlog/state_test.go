package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// ---- fixtures ----

var testTeam = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

type key struct {
	id  *identity.Identity
	pub identity.Public
}

func (k key) kid() [32]byte { return wire.KeyID(k.pub.Sign) }

var keyPool []key

// keys returns n distinct identities, cached across tests (X-Wing key
// generation is not free).
func keys(t testing.TB, n int) []key {
	t.Helper()
	for len(keyPool) < n {
		id, err := identity.New(testTeam)
		if err != nil {
			t.Fatal(err)
		}
		keyPool = append(keyPool, key{id: id, pub: id.Public()})
	}
	return keyPool[:n]
}

type edKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newEd(t testing.TB) edKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return edKey{pub, priv}
}

// mkEntry signs body under kind's domain by each signer and sorts the
// signatures by signer key id (the canonical order).
func mkEntry(kind Kind, body []byte, signers ...ed25519.PrivateKey) Entry {
	e := Entry{Kind: kind, Body: body}
	for _, s := range signers {
		e.Sigs = append(e.Sigs, wire.Sign(s, kind.Domain(), body))
	}
	slices.SortStableFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	return e
}

// header returns the correct next header for st, proposed by p.
func header(st *State, p key) Header {
	return Header{TeamID: st.TeamID, Seq: st.Seq, Prev: st.LastHash, Proposer: p.kid()}
}

type world struct {
	founders [2]key
	log      edKey // log node
	front    edKey
	wits     []edKey
	genesis  Genesis
}

func newWorld(t testing.TB, nWit int, quorum uint8) *world {
	t.Helper()
	ks := keys(t, 2)
	w := &world{founders: [2]key{ks[0], ks[1]}, log: newEd(t), front: newEd(t)}
	var wpubs []ed25519.PublicKey
	for i := 0; i < nWit; i++ {
		k := newEd(t)
		w.wits = append(w.wits, k)
		wpubs = append(wpubs, k.pub)
	}
	w.genesis = Genesis{
		Header: Header{TeamID: testTeam, Proposer: ks[0].kid()},
		Name:   "acme",
		Founders: [2]Founder{
			{Public: ks[0].pub, Name: "alice"},
			{Public: ks[1].pub, Name: "bob"},
		},
		Nodes: []Node{
			{Key: w.log.pub, Role: RoleLog, Addr: "log.example:7000"},
			{Key: w.front.pub, Role: RoleFront, Addr: "front.example:7000"},
		},
		Witnesses: wpubs,
		Quorum:    quorum,
		KnockPort: 7000,
		Created:   1765584000,
	}
	return w
}

func (w *world) genesisEntry() Entry {
	return mkEntry(KindGenesis, w.genesis.Marshal(), w.founders[0].id.Sign, w.founders[1].id.Sign)
}

func (w *world) start(t testing.TB) *State {
	t.Helper()
	st, err := Apply(nil, w.genesisEntry())
	if err != nil {
		t.Fatalf("genesis: %v", err)
	}
	return st
}

func mustApply(t testing.TB, st *State, e Entry) *State {
	t.Helper()
	ns, err := Apply(st, e)
	if err != nil {
		t.Fatalf("apply %v: %v", e.Kind, err)
	}
	return ns
}

func wantRule(t testing.TB, err error) {
	t.Helper()
	if !errors.Is(err, ErrRule) {
		t.Fatalf("want ErrRule, got %v", err)
	}
}

func scopeCreate(st *State, name string, p key, signers ...key) Entry {
	b := ScopeChange{Header: header(st, p), Scope: name}
	return mkEntry(KindScopeCreate, b.Marshal(), privs(signers)...)
}

func memberAdd(st *State, m key, name, scope string, p key, signers ...key) Entry {
	b := MemberAdd{Header: header(st, p), Member: m.pub, Name: name, Scope: scope}
	return mkEntry(KindMemberAdd, b.Marshal(), privs(signers)...)
}

func memberRemove(st *State, m key, scope string, p key, signers ...key) Entry {
	b := MemberRemove{Header: header(st, p), Key: m.kid(), Scope: scope}
	return mkEntry(KindMemberRemove, b.Marshal(), privs(signers)...)
}

func scopeAdminAdd(st *State, m key, scope string, p key, signers ...key) Entry {
	b := ScopeAdminChange{Header: header(st, p), Scope: scope, Key: m.kid()}
	return mkEntry(KindScopeAdminAdd, b.Marshal(), privs(signers)...)
}

func scopeAdminRemove(st *State, m key, scope string, p key, signers ...key) Entry {
	b := ScopeAdminChange{Header: header(st, p), Scope: scope, Key: m.kid()}
	return mkEntry(KindScopeAdminRemove, b.Marshal(), privs(signers)...)
}

func teamAdminAdd(st *State, m key, p key, signers ...key) Entry {
	b := TeamAdminChange{Header: header(st, p), Key: m.kid()}
	return mkEntry(KindTeamAdminAdd, b.Marshal(), privs(signers)...)
}

func teamAdminRemove(st *State, m key, p key, signers ...key) Entry {
	b := TeamAdminChange{Header: header(st, p), Key: m.kid()}
	return mkEntry(KindTeamAdminRemove, b.Marshal(), privs(signers)...)
}

func witnessSet(st *State, wits []ed25519.PublicKey, q uint8, p key, signers ...key) Entry {
	b := WitnessSet{Header: header(st, p), Witnesses: wits, Quorum: q}
	return mkEntry(KindWitnessSet, b.Marshal(), privs(signers)...)
}

func privs(ks []key) []ed25519.PrivateKey {
	var out []ed25519.PrivateKey
	for _, k := range ks {
		out = append(out, k.id.Sign)
	}
	return out
}

// ---- genesis ----

func TestGenesisNeedsTwoFounders(t *testing.T) {
	w := newWorld(t, 1, 1)
	body := w.genesis.Marshal()
	a, b := w.founders[0].id.Sign, w.founders[1].id.Sign

	_, err := Apply(nil, mkEntry(KindGenesis, body, a))
	wantRule(t, err)

	st, err := Apply(nil, mkEntry(KindGenesis, body, a, b))
	if err != nil {
		t.Fatalf("two founders: %v", err)
	}
	if len(st.TeamAdmins) != 2 || len(st.Members) != 2 || st.Seq != 1 {
		t.Fatalf("bad genesis state: %+v", st)
	}

	_, err = Apply(nil, mkEntry(KindGenesis, body, a, a))
	wantRule(t, err)

	// Both founders the same key.
	g := w.genesis
	g.Founders[1].Public = g.Founders[0].Public
	_, err = Apply(nil, mkEntry(KindGenesis, g.Marshal(), a, a))
	wantRule(t, err)

	// A stranger's signature does not stand in for a founder.
	x := keys(t, 3)[2]
	_, err = Apply(nil, mkEntry(KindGenesis, body, a, x.id.Sign))
	wantRule(t, err)
}

func TestGenesisRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	a, b := w.founders[0].id.Sign, w.founders[1].id.Sign
	// Each mut must reassign slices, never write into them: g shares them
	// with w.genesis.
	for _, c := range []struct {
		name string
		mut  func(*Genesis)
	}{
		{"no witnesses", func(g *Genesis) { g.Witnesses = nil }},
		{"quorum 0", func(g *Genesis) { g.Quorum = 0 }},
		{"quorum above witness count", func(g *Genesis) { g.Quorum = 2 }},
		{"duplicate witness", func(g *Genesis) {
			g.Witnesses = []ed25519.PublicKey{w.wits[0].pub, w.wits[0].pub}
			g.Quorum = 2
		}},
		{"no log node", func(g *Genesis) { g.Nodes = g.Nodes[1:] }},
		{"zero team id", func(g *Genesis) { g.TeamID = [16]byte{} }},
		{"zero knock port", func(g *Genesis) { g.KnockPort = 0 }},
		{"seq 1", func(g *Genesis) { g.Seq = 1 }},
		{"prev set", func(g *Genesis) { g.Prev[0] = 1 }},
		{"empty name", func(g *Genesis) { g.Name = "" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := w.genesis
			c.mut(&g)
			_, err := Apply(nil, mkEntry(KindGenesis, g.Marshal(), a, b))
			wantRule(t, err)
		})
	}
}

func TestSecondGenesisRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	st := w.start(t)
	g := w.genesis
	g.Header = header(st, w.founders[0])
	_, err := Apply(st, mkEntry(KindGenesis, g.Marshal(), w.founders[0].id.Sign, w.founders[1].id.Sign))
	wantRule(t, err)
	// A non-genesis first entry is refused too.
	_, err = Apply(nil, scopeCreate(st, "eng", w.founders[0], w.founders[0], w.founders[1]))
	wantRule(t, err)
}

// TestSignatureListCanonical: one (body, signer set) has one encoding.
func TestSignatureListCanonical(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 3)
	A, B, X := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	good := scopeCreate(st, "eng", A, A, B)
	mustApply(t, st, good)

	// A junk extra signer (valid signature, not eligible) is refused.
	junk := scopeCreate(st, "eng", A, A, B, X)
	_, err := Apply(st, junk)
	wantRule(t, err)
	// An extra signer that is not even a member, with a garbage signature.
	g := scopeCreate(st, "eng", A, A, B)
	g.Sigs = append(g.Sigs, wire.Signed{Alg: wire.AlgEd25519, Signer: [32]byte{0xff}, Domain: g.Kind.Domain(), Body: g.Body, Sig: make([]byte, 64)})
	_, err = Apply(st, g)
	wantRule(t, err)

	// A duplicated signature is refused.
	dup := scopeCreate(st, "eng", A, A, B)
	dup.Sigs = append(dup.Sigs, dup.Sigs[1])
	_, err = Apply(st, dup)
	wantRule(t, err)
	dup = scopeCreate(st, "eng", A, A, B)
	dup.Sigs = []wire.Signed{dup.Sigs[0], dup.Sigs[0], dup.Sigs[1]}
	_, err = Apply(st, dup)
	wantRule(t, err)

	// Unsorted signers are refused.
	uns := scopeCreate(st, "eng", A, A, B)
	uns.Sigs[0], uns.Sigs[1] = uns.Sigs[1], uns.Sigs[0]
	_, err = Apply(st, uns)
	wantRule(t, err)

	// A short signature is refused by Apply and cannot be decoded.
	short := scopeCreate(st, "eng", A, A, B)
	short.Sigs[1].Sig = short.Sigs[1].Sig[:63]
	_, err = Apply(st, short)
	wantRule(t, err)
	if _, err := UnmarshalEntry(short.Marshal()); err == nil {
		t.Fatal("entry with a 63-byte signature decoded")
	}
	// The accepted encoding round-trips exactly.
	d, err := UnmarshalEntry(good.Marshal())
	if err != nil || !bytes.Equal(d.Marshal(), good.Marshal()) {
		t.Fatalf("round trip: %v", err)
	}
}

// ---- membership ----

func TestMemberAddTwoAdmins(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 6)
	A, B := w.founders[0], w.founders[1]
	s1, s2, m, x := ks[2], ks[3], ks[4], ks[5]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, s1, "s1", "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, s2, "s2", "eng", A, A, B))
	st = mustApply(t, st, scopeAdminAdd(st, s1, "eng", A, A, B))
	st = mustApply(t, st, scopeAdminAdd(st, s2, "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, x, "x", "eng", A, A, B)) // plain member

	// One admin.
	_, err := Apply(st, memberAdd(st, m, "m", "eng", s1, s1))
	wantRule(t, err)
	// One admin twice.
	_, err = Apply(st, memberAdd(st, m, "m", "eng", s1, s1, s1))
	wantRule(t, err)
	// One scope admin plus a non-admin member.
	_, err = Apply(st, memberAdd(st, m, "m", "eng", s1, s1, x))
	wantRule(t, err)
	// Two scope admins.
	if _, err := Apply(st, memberAdd(st, m, "m", "eng", s1, s1, s2)); err != nil {
		t.Fatalf("two scope admins: %v", err)
	}
	// One scope admin plus one team admin.
	ns, err := Apply(st, memberAdd(st, m, "m", "eng", s1, s1, A))
	if err != nil {
		t.Fatalf("scope+team admin: %v", err)
	}
	if got := ns.Members[m.kid()].Scopes; !reflect.DeepEqual(got, []string{"eng"}) {
		t.Fatalf("scopes = %v", got)
	}
	// Scope admins of another scope do not count.
	st2 := mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	_, err = Apply(st2, memberAdd(st2, m, "m", "ops", s1, s1, s2))
	wantRule(t, err)
	// Unknown scope.
	_, err = Apply(st, memberAdd(st, m, "m", "nope", A, A, B))
	wantRule(t, err)
}

func TestMemberReAddDifferentKeyRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 4)
	A, B, m, other := w.founders[0], w.founders[1], ks[2], ks[3]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	st = mustApply(t, st, memberAdd(st, m, "m", "eng", A, A, B))
	// Same signing key, swapped encryption key: refused.
	sub := key{id: m.id, pub: identity.Public{Sign: m.pub.Sign, Enc: other.pub.Enc}}
	_, err := Apply(st, memberAdd(st, sub, "m", "ops", A, A, B))
	wantRule(t, err)
	// Already in the scope.
	_, err = Apply(st, memberAdd(st, m, "m", "eng", A, A, B))
	wantRule(t, err)
	// Same public, second scope: fine.
	st = mustApply(t, st, memberAdd(st, m, "m", "ops", A, A, B))
	if got := st.Members[m.kid()].Scopes; !reflect.DeepEqual(got, []string{"eng", "ops"}) {
		t.Fatalf("scopes = %v", got)
	}
	// Removal is per scope.
	st = mustApply(t, st, memberRemove(st, m, "eng", A, A, B))
	if got := st.Members[m.kid()].Scopes; !reflect.DeepEqual(got, []string{"ops"}) {
		t.Fatalf("scopes = %v", got)
	}
	st = mustApply(t, st, memberRemove(st, m, "ops", A, A, B))
	if _, ok := st.Members[m.kid()]; ok {
		t.Fatal("member with no scopes and no role should be gone")
	}
}

func TestRemoveAdminHolderRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 5)
	A, B, s1, s2, c := w.founders[0], w.founders[1], ks[2], ks[3], ks[4]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	for i, k := range []key{s1, s2, c} {
		st = mustApply(t, st, memberAdd(st, k, fmt.Sprintf("k%d", i), "eng", A, A, B))
	}
	st = mustApply(t, st, scopeAdminAdd(st, s1, "eng", A, A, B))
	st = mustApply(t, st, scopeAdminAdd(st, s2, "eng", A, A, B))
	st = mustApply(t, st, teamAdminAdd(st, c, A, A, B))

	// Two scope admins cannot remove a team admin by removing the member.
	_, err := Apply(st, memberRemove(st, c, "eng", s1, s1, s2))
	wantRule(t, err)
	// Nor a scope admin, even with team admins signing.
	_, err = Apply(st, memberRemove(st, s1, "eng", A, A, B))
	wantRule(t, err)
	// After the role goes under its own rule, removal works.
	st = mustApply(t, st, scopeAdminRemove(st, s1, "eng", A, A, B))
	if m, ok := st.Members[s1.kid()]; !ok || !slices.Equal(m.Scopes, []string{"eng"}) {
		t.Fatal("removing a scope admin role must not change membership (R13)")
	}
	st = mustApply(t, st, memberRemove(st, s1, "eng", s2, s2, A))
	if _, ok := st.Members[s1.kid()]; ok {
		t.Fatal("s1 should be gone")
	}
	// Scope admin changes need 2 team admins: scope admins don't count.
	_, err = Apply(st, scopeAdminRemove(st, s2, "eng", s2, s2, A))
	wantRule(t, err)
}

func TestRemoveScopelessMember(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 5)
	A, B, C, s1, x := w.founders[0], w.founders[1], ks[2], ks[3], ks[4]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, x, "x", "eng", A, A, B))
	// A plain member still in a scope: refused (use the per-scope removal).
	_, err0 := Apply(st, memberRemove(st, x, "", A, A, B))
	wantRule(t, err0)
	st = mustApply(t, st, memberAdd(st, C, "c", "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, s1, "s1", "eng", A, A, B))
	st = mustApply(t, st, scopeAdminAdd(st, s1, "eng", A, A, B))
	st = mustApply(t, st, teamAdminAdd(st, C, A, A, B))

	// Still in a scope: refused.
	_, err := Apply(st, memberRemove(st, s1, "", A, A, B))
	wantRule(t, err)
	// Still a team admin (and in a scope): refused.
	_, err = Apply(st, memberRemove(st, C, "", A, A, B))
	wantRule(t, err)

	// A founder who was never in a scope loses the team admin role.
	st = mustApply(t, st, teamAdminRemove(st, B, A, A, C))
	// One team admin is not enough.
	_, err = Apply(st, memberRemove(st, B, "", A, A))
	wantRule(t, err)
	// A scope admin does not count.
	_, err = Apply(st, memberRemove(st, B, "", A, A, s1))
	wantRule(t, err)
	// Two team admins remove the scopeless former admin.
	st = mustApply(t, st, memberRemove(st, B, "", A, A, C))
	if _, ok := st.Members[B.kid()]; ok {
		t.Fatal("scopeless member not removed")
	}
	// Not a member any more: refused.
	_, err = Apply(st, memberRemove(st, B, "", A, A, C))
	wantRule(t, err)
}

func TestTeamAdminFloor(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 3)
	A, B, C := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	_, err := Apply(st, teamAdminRemove(st, B, A, A, B))
	wantRule(t, err)

	// Adding a team admin needs 2 team admins and an existing member.
	_, err = Apply(st, teamAdminAdd(st, C, A, A, B))
	wantRule(t, err) // C is not a member
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, C, "c", "eng", A, A, B))
	_, err = Apply(st, teamAdminAdd(st, C, A, A))
	wantRule(t, err)
	st = mustApply(t, st, teamAdminAdd(st, C, A, A, B))
	// Three: one can go, then the floor holds again.
	st = mustApply(t, st, teamAdminRemove(st, B, A, A, C))
	// R13: removing the role never removes membership.
	if _, ok := st.Members[B.kid()]; !ok || st.TeamAdmins[B.kid()] {
		t.Fatal("B should stay a member, without the team admin role")
	}
	_, err = Apply(st, teamAdminRemove(st, C, A, A, C))
	wantRule(t, err)
	// The removed admin's signature no longer counts.
	_, err = Apply(st, scopeCreate(st, "ops", A, A, B))
	wantRule(t, err)
}

func TestProposerMustSign(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 3)
	A, B, C := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	// Proposer C is not a signer.
	_, err := Apply(st, scopeCreate(st, "eng", C, A, B))
	wantRule(t, err)
	// Proposer B signs but the order doesn't matter.
	mustApply(t, st, scopeCreate(st, "eng", B, A, B))
}

func TestSigDomainAndBodyChecked(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	e := scopeCreate(st, "eng", A, A, B)
	// Re-sign B's signature under another kind's domain.
	e.Sigs[1] = wire.Sign(B.id.Sign, KindScopeDelete.Domain(), e.Body)
	_, err := Apply(st, e)
	wantRule(t, err)
	// A signature over another body.
	e = scopeCreate(st, "eng", A, A, B)
	e.Sigs[1] = wire.Sign(B.id.Sign, KindScopeCreate.Domain(), append([]byte{}, e.Body[:len(e.Body)-1]...))
	_, err = Apply(st, e)
	wantRule(t, err)
	// A forged signature by an admin key.
	e = scopeCreate(st, "eng", A, A, B)
	e.Sigs[1].Sig = append([]byte{}, e.Sigs[1].Sig...)
	e.Sigs[1].Sig[0] ^= 1
	_, err = Apply(st, e)
	wantRule(t, err)
	// Kind changed after signing.
	e = scopeCreate(st, "eng", A, A, B)
	e.Kind = KindScopeDelete
	_, err = Apply(st, e)
	wantRule(t, err)
	// Unknown kind.
	e = scopeCreate(st, "eng", A, A, B)
	e.Kind = 200
	_, err = Apply(st, e)
	wantRule(t, err)
}

// ---- header binding (R7) ----

func TestOldEntryReplayRefused(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 3)
	A, B, C := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	st = mustApply(t, st, memberAdd(st, C, "c", "eng", A, A, B))
	add := teamAdminAdd(st, C, A, A, B)
	st = mustApply(t, st, add)
	st = mustApply(t, st, teamAdminRemove(st, C, A, A, B))
	// The server re-appends the old, validly signed add.
	_, err := Apply(st, add)
	wantRule(t, err)
}

func TestHeaderBinding(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	sign := func(h Header) Entry {
		b := ScopeChange{Header: h, Scope: "eng"}
		return mkEntry(KindScopeCreate, b.Marshal(), A.id.Sign, B.id.Sign)
	}
	for _, c := range []struct {
		name string
		mut  func(*Header)
	}{
		{"prev", func(h *Header) { h.Prev[5] ^= 1 }},
		{"seq ahead", func(h *Header) { h.Seq++ }},
		{"seq 0", func(h *Header) { h.Seq = 0 }},
		{"team", func(h *Header) { h.TeamID[0] ^= 1 }},
	} {
		h := header(st, A)
		c.mut(&h)
		if _, err := Apply(st, sign(h)); !errors.Is(err, ErrRule) {
			t.Fatalf("%s: want ErrRule, got %v", c.name, err)
		}
	}

	ns := mustApply(t, st, sign(header(st, A)))
	if ns.Seq != st.Seq+1 || ns.LastHash == st.LastHash {
		t.Fatal("seq/hash not advanced")
	}
	if ns.LastHash != EntryHash(KindScopeCreate, sign(header(st, A)).Body) {
		t.Fatal("LastHash is not the entry hash")
	}
}

func TestApplyFailureLeavesStateUnchanged(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	before := st.Clone()
	_, err := Apply(st, teamAdminRemove(st, B, A, A, B))
	wantRule(t, err)
	if !reflect.DeepEqual(before, st) {
		t.Fatal("failed Apply changed the input state")
	}
	ns := mustApply(t, st, scopeCreate(st, "ops", A, A, B))
	if !reflect.DeepEqual(before, st) || len(ns.Scopes) != 2 {
		t.Fatal("successful Apply changed the input state")
	}
}

// ---- witnesses and nodes ----

func TestQuorumLoweringRefused(t *testing.T) {
	w := newWorld(t, 2, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	wits := []ed25519.PublicKey{w.wits[0].pub, w.wits[1].pub}
	// Raising: allowed under 2 team admins.
	_, err := Apply(st, witnessSet(st, wits, 2, A, A))
	wantRule(t, err)
	st = mustApply(t, st, witnessSet(st, wits, 2, A, A, B))
	if st.Quorum != 2 {
		t.Fatal("quorum not raised")
	}
	// Lowering: refused pending security-key checks.
	_, err = Apply(st, witnessSet(st, wits, 1, A, A, B))
	if !errors.Is(err, ErrNeedsKeyCheck) {
		t.Fatalf("want ErrNeedsKeyCheck, got %v", err)
	}
	// Quorum above the set size, empty set, witness equal to a node key.
	_, err = Apply(st, witnessSet(st, wits[:1], 2, A, A, B))
	wantRule(t, err)
	_, err = Apply(st, witnessSet(st, nil, 2, A, A, B))
	wantRule(t, err)
	_, err = Apply(st, witnessSet(st, []ed25519.PublicKey{wits[0], w.log.pub}, 2, A, A, B))
	wantRule(t, err)
}

func TestNodeSetNeedsLogNode(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	other := newEd(t)
	mk := func(nodes []Node) Entry {
		b := NodeSet{Header: header(st, A), Nodes: nodes}
		return mkEntry(KindNodeSet, b.Marshal(), A.id.Sign, B.id.Sign)
	}
	_, err := Apply(st, mk([]Node{{Key: other.pub, Role: RoleFront, Addr: "f:1"}}))
	wantRule(t, err)
	_, err = Apply(st, mk([]Node{{Key: other.pub, Role: 9, Addr: "f:1"}}))
	wantRule(t, err)
	_, err = Apply(st, mk([]Node{{Key: w.wits[0].pub, Role: RoleLog, Addr: "l:1"}}))
	wantRule(t, err)
	ns := mustApply(t, st, mk([]Node{{Key: other.pub, Role: RoleLog, Addr: "l:1"}}))
	if len(ns.Nodes) != 1 || !ns.Nodes[0].Key.Equal(other.pub) {
		t.Fatal("node set not replaced")
	}
}

func TestScopeDeleteMustBeEmpty(t *testing.T) {
	w := newWorld(t, 1, 1)
	ks := keys(t, 3)
	A, B, m := w.founders[0], w.founders[1], ks[2]
	st := w.start(t)
	st = mustApply(t, st, scopeCreate(st, "eng", A, A, B))
	_, err := Apply(st, scopeCreate(st, "eng", A, A, B))
	wantRule(t, err)
	st = mustApply(t, st, memberAdd(st, m, "m", "eng", A, A, B))
	del := func(st *State) Entry {
		b := ScopeChange{Header: header(st, A), Scope: "eng"}
		return mkEntry(KindScopeDelete, b.Marshal(), A.id.Sign, B.id.Sign)
	}
	_, err = Apply(st, del(st))
	wantRule(t, err)
	st = mustApply(t, st, memberRemove(st, m, "eng", A, A, B))
	st = mustApply(t, st, del(st))
	if len(st.Scopes) != 0 {
		t.Fatal("scope not deleted")
	}
}

// ---- replay ----

func TestReplayMatchesApply(t *testing.T) {
	w := newWorld(t, 3, 1)
	ks := keys(t, 8)
	r := mrand.New(mrand.NewPCG(1, 2))
	scopes := []string{"eng", "ops", "sales"}

	st := w.start(t)
	entries := []Entry{w.genesisEntry()}
	states := []*State{st.Clone()}

	pick := func() key { return ks[r.IntN(len(ks))] }
	// signers: two random admins eligible for scope s ("" = team admins).
	admins := func(st *State, s string) []key {
		var out []key
		for _, k := range ks {
			if st.TeamAdmins[k.kid()] || (s != "" && st.Scopes[s][k.kid()]) {
				out = append(out, k)
			}
		}
		r.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		return out
	}
	applied := 0
	for i := 0; i < 400 && applied < 60; i++ {
		s := scopes[r.IntN(len(scopes))]
		var e Entry
		var as []key
		switch r.IntN(8) {
		case 0:
			as = admins(st, "")
			e = scopeCreate(st, s, as[0], as[:2]...)
		case 1, 2:
			as = admins(st, s)
			if len(as) < 2 {
				continue
			}
			k := pick()
			e = memberAdd(st, k, fmt.Sprintf("n%x", k.kid()), s, as[0], as[:2]...)
		case 3:
			as = admins(st, s)
			if len(as) < 2 {
				continue
			}
			e = memberRemove(st, pick(), s, as[0], as[:2]...)
		case 4:
			as = admins(st, "")
			e = scopeAdminAdd(st, pick(), s, as[0], as[:2]...)
		case 5:
			as = admins(st, "")
			e = scopeAdminRemove(st, pick(), s, as[0], as[:2]...)
		case 6:
			as = admins(st, "")
			e = teamAdminAdd(st, pick(), as[0], as[:2]...)
		case 7:
			as = admins(st, "")
			e = teamAdminRemove(st, pick(), as[0], as[:2]...)
		}
		ns, err := Apply(st, e)
		if err != nil {
			continue
		}
		st = ns
		entries = append(entries, e)
		states = append(states, ns.Clone())
		applied++
	}
	if applied < 20 {
		t.Fatalf("only %d random entries applied", applied)
	}
	for i := range entries {
		got, err := Replay(entries[:i+1])
		if err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
		if !reflect.DeepEqual(got, states[i]) {
			t.Fatalf("replay of %d entries differs from step-by-step Apply", i+1)
		}
	}
	if _, err := Replay(nil); err == nil {
		t.Fatal("empty replay should fail")
	}
	// Round-trip every entry through the wire form, then replay.
	var decoded []Entry
	for _, e := range entries {
		d, err := UnmarshalEntry(e.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		decoded = append(decoded, d)
	}
	got, err := Replay(decoded)
	if err != nil || !reflect.DeepEqual(got, st) {
		t.Fatalf("decoded replay: %v", err)
	}
}

// ---- encoding errors ----

func TestOverCapCountIsTooLong(t *testing.T) {
	w := newWorld(t, 1, 1)
	wits := make([]ed25519.PublicKey, maxWitnesses+1)
	for i := range wits {
		wits[i] = w.wits[0].pub
	}
	var ws WitnessSet
	if err := ws.Unmarshal(WitnessSet{Witnesses: wits, Quorum: 1}.Marshal()); !errors.Is(err, wire.ErrTooLong) {
		t.Fatalf("witnesses: want ErrTooLong, got %v", err)
	}
	nodes := make([]Node, maxNodes+1)
	for i := range nodes {
		nodes[i] = w.genesis.Nodes[0]
	}
	var ns NodeSet
	if err := ns.Unmarshal(NodeSet{Nodes: nodes}.Marshal()); !errors.Is(err, wire.ErrTooLong) {
		t.Fatalf("nodes: want ErrTooLong, got %v", err)
	}
}

func TestUnknownKindError(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	e := scopeCreate(st, "eng", A, A, B)
	e.Kind = 200
	_, err := Apply(st, e)
	if !errors.Is(err, ErrRule) || !errors.Is(err, ErrKind) {
		t.Fatalf("Apply: want ErrRule and ErrKind, got %v", err)
	}
	_, err = UnmarshalEntry(e.Marshal())
	if !errors.Is(err, ErrRule) || !errors.Is(err, ErrKind) {
		t.Fatalf("UnmarshalEntry: want ErrRule and ErrKind, got %v", err)
	}
}

// TestKnownKindWithoutRuleRefused: a kind added to kindNames without a case
// in apply must be refused (fail closed), never accepted.
func TestKnownKindWithoutRuleRefused(t *testing.T) {
	const k Kind = 250
	kindNames[k] = "test-kind-without-rule"
	defer delete(kindNames, k)
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	e := mkEntry(k, ScopeChange{Header: header(st, A), Scope: "eng"}.Marshal(), A.id.Sign, B.id.Sign)
	if _, err := Apply(st, e); !errors.Is(err, ErrRule) || !errors.Is(err, ErrKind) {
		t.Fatalf("known kind without a rule: want ErrRule and ErrKind, got %v", err)
	}
}

// TestEmergencyStopNeedsKeys (P6-1): the emergency stop and its undoing
// are refused with ErrNeedsKeyCheck however they arrive: applied with
// both team admins' signatures, proposed (CheckProposal, SigsNeeded) and
// replayed; the entry decodes (the kinds are known), and a refused Apply
// changes nothing.
func TestEmergencyStopNeedsKeys(t *testing.T) {
	w := newWorld(t, 1, 1)
	A, B := w.founders[0], w.founders[1]
	st := w.start(t)
	for _, k := range []Kind{KindEmergencyStop, KindEmergencyResume} {
		body := EmergencyStop{Header: header(st, A)}.Marshal()
		var got EmergencyStop
		if err := got.Unmarshal(body); err != nil || got.Header != header(st, A) {
			t.Fatalf("%s: body round trip: %+v %v", k, got, err)
		}
		e := mkEntry(k, body, A.id.Sign, B.id.Sign)
		if _, err := UnmarshalEntry(e.Marshal()); err != nil {
			t.Fatalf("%s: a known kind does not decode: %v", k, err)
		}
		seq, last := st.Seq, st.LastHash
		if ns, err := Apply(st, e); !errors.Is(err, ErrNeedsKeyCheck) || ns != nil {
			t.Fatalf("%s: Apply: %v, want ErrNeedsKeyCheck", k, err)
		}
		if st.Seq != seq || st.LastHash != last {
			t.Fatalf("%s: a refused Apply changed the state", k)
		}
		if err := CheckProposal(st, k, body); !errors.Is(err, ErrNeedsKeyCheck) {
			t.Fatalf("%s: CheckProposal: %v, want ErrNeedsKeyCheck", k, err)
		}
		if _, err := SigsNeeded(st, k, body); !errors.Is(err, ErrNeedsKeyCheck) {
			t.Fatalf("%s: SigsNeeded: %v, want ErrNeedsKeyCheck", k, err)
		}
		if !strings.Contains(fmt.Sprint(CheckProposal(st, k, body)), k.String()+" needs two team admins' security keys") {
			t.Fatalf("%s: the refusal does not say why: %v", k, CheckProposal(st, k, body))
		}
		if _, err := Replay([]Entry{w.genesisEntry(), e}); !errors.Is(err, ErrNeedsKeyCheck) {
			t.Fatalf("%s: Replay: %v, want ErrNeedsKeyCheck", k, err)
		}
		// Refused even with a malformed body: nothing of it is read.
		if _, err := Apply(st, mkEntry(k, []byte{1}, A.id.Sign, B.id.Sign)); !errors.Is(err, ErrNeedsKeyCheck) {
			t.Fatalf("%s: Apply of a short body: %v, want ErrNeedsKeyCheck", k, err)
		}
	}
	if KindEmergencyStop != 16 || KindEmergencyResume != 17 || KindEmergencyStop.String() != "emergency-stop" ||
		KindEmergencyResume.String() != "emergency-resume" {
		t.Fatal("kind numbers or names (P6-21)")
	}
}
