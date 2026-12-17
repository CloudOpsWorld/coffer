package items

import (
	"bytes"
	"errors"
	"testing"

	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

var (
	testTeam = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	testItem = [16]byte{0xa0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
)

const testScope = "ops"

// world is a small team: two team admins, one scope admin of "ops", two
// members of "ops" and one member of another scope "eng".
type world struct {
	st                        *teamlog.State
	ta1, ta2, sa, m1, m2, eng *identity.Identity
}

func kid(id *identity.Identity) [32]byte { return wire.KeyID(id.Public().Sign) }

func newID(t testing.TB) *identity.Identity {
	t.Helper()
	id, err := identity.New(testTeam)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Wipe)
	return id
}

func newWorld(t testing.TB) *world {
	t.Helper()
	w := &world{ta1: newID(t), ta2: newID(t), sa: newID(t), m1: newID(t), m2: newID(t), eng: newID(t)}
	st := &teamlog.State{
		TeamID:     testTeam,
		Members:    map[[32]byte]teamlog.Member{},
		TeamAdmins: map[[32]byte]bool{kid(w.ta1): true, kid(w.ta2): true},
		Scopes: map[string]map[[32]byte]bool{
			testScope: {kid(w.sa): true},
			"eng":     {},
		},
	}
	add := func(id *identity.Identity, name string, scopes ...string) {
		st.Members[kid(id)] = teamlog.Member{Public: id.Public(), Name: name, Scopes: scopes}
	}
	add(w.ta1, "ta1")
	add(w.ta2, "ta2")
	add(w.sa, "sa", testScope)
	add(w.m1, "m1", testScope)
	add(w.m2, "m2", testScope)
	add(w.eng, "eng", "eng")
	w.st = st
	return w
}

// admins are the admins of "ops": the team admins plus the scope admin.
func (w *world) admins() []identity.Public {
	return []identity.Public{w.ta1.Public(), w.ta2.Public(), w.sa.Public()}
}

func (w *world) version(t testing.TB, v uint64, tier Tier, content []byte) Built {
	t.Helper()
	b, err := NewVersion(testTeam, testItem, testScope, v, tier, content, 1, w.admins(), w.sa)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// shareOf opens id's share of b.
func shareOf(b Built, id *identity.Identity) ([]byte, error) {
	return ShareOf(b.Version, b.Def, recOf(b, id), id)
}

// recOf is id's record in b (decoded, not verified); a zero record if id
// holds none.
func recOf(b Built, id *identity.Identity) ShareRecord {
	for _, s := range b.Shares {
		if r, err := UnmarshalShareRecord(s.Body); err == nil && r.Holder == kid(id) {
			return r
		}
	}
	return ShareRecord{}
}

// keyOf is a_v rebuilt from the shares of ids (a test may combine).
func keyOf(t testing.TB, b Built, ids ...*identity.Identity) []byte {
	t.Helper()
	var shares [][]byte
	for _, id := range ids {
		s, err := shareOf(b, id)
		if err != nil {
			t.Fatal(err)
		}
		shares = append(shares, s)
	}
	a, err := shamir.Combine(shares)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestTierValuesMatchTeamlog(t *testing.T) {
	if uint8(TierStandard) != teamlog.TierStandard || uint8(TierSensitive) != teamlog.TierSensitive || uint8(TierTop) != teamlog.TierTop {
		t.Fatal("items and teamlog tiers differ")
	}
}

func TestVersionRoundTrip(t *testing.T) {
	w := newWorld(t)
	content := []byte("hunter2 and a long secret")
	for _, tier := range []Tier{TierStandard, TierSensitive} {
		b := w.version(t, 1, tier, content)
		ver := b.Version
		if len(b.Shares) != 3 || len(b.Def.Holders) != 3 || b.Def.K != 1 {
			t.Fatalf("shares: %d, def %+v", len(b.Shares), b.Def)
		}
		if bytes.Contains(ver.Ciphertext, content) {
			t.Fatal("content in clear")
		}
		for _, adm := range []*identity.Identity{w.ta1, w.ta2, w.sa} {
			got, err := OpenVersion(ver, keyOf(t, b, adm), ver.W)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, content) {
				t.Fatalf("got %q", got)
			}
		}
		if err := CheckW(ver, ver.W); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVersionAAD(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 4, TierSensitive, []byte("content"))
	ver := b.Version
	a := keyOf(t, b, w.ta1)
	mut := map[string]func(*Version){
		"tier":    func(v *Version) { v.Tier = TierStandard },
		"version": func(v *Version) { v.V = 5 },
		"item":    func(v *Version) { v.ItemID[0] ^= 1 },
		"team":    func(v *Version) { v.TeamID[0] ^= 1 },
		"scope":   func(v *Version) { v.Scope = "eng" },
	}
	// W matches WSum, so a changed context fails at the unwrap, which is
	// what a wrong a_v looks like.
	for name, f := range mut {
		c := ver
		f(&c)
		if _, err := OpenVersion(c, a, ver.W); !errors.Is(err, ErrSharesCorrupt) {
			t.Errorf("%s changed: err = %v, want ErrSharesCorrupt", name, err)
		}
	}
	// The share itself is bound to the version context.
	c := b
	c.Version.V = 5
	c.Def.V = 5
	if _, err := shareOf(c, w.ta1); !errors.Is(err, ErrOpen) {
		t.Errorf("share opened under another version: %v", err)
	}
}

func TestNewVersionFreshKeys(t *testing.T) {
	w := newWorld(t)
	b1 := w.version(t, 1, TierStandard, []byte("same"))
	b2 := w.version(t, 1, TierStandard, []byte("same"))
	v1, v2 := b1.Version, b2.Version
	if bytes.Equal(v1.W, v2.W) || bytes.Equal(v1.Ciphertext, v2.Ciphertext) {
		t.Fatal("W or ciphertext repeated")
	}
	a1, a2 := keyOf(t, b1, w.sa), keyOf(t, b2, w.sa)
	if bytes.Equal(a1, a2) {
		t.Fatal("a repeated")
	}
	for i := range b1.Shares {
		if bytes.Equal(b1.Shares[i].Body, b2.Shares[i].Body) {
			t.Fatal("share repeated")
		}
	}
	// a and W of one version do not open the other.
	if _, err := OpenVersion(v2, a1, v2.W); err == nil {
		t.Fatal("a from v1 opened v2")
	}
	if _, err := OpenVersion(v2, a2, v1.W); err == nil {
		t.Fatal("W from v1 opened v2")
	}
}

func TestNewVersionRefused(t *testing.T) {
	w := newWorld(t)
	if _, err := NewVersion(testTeam, testItem, testScope, 1, TierTop, []byte("x"), 1, w.admins(), w.sa); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("top: %v", err)
	}
	for _, tier := range []Tier{0, 4, 255} {
		if _, err := NewVersion(testTeam, testItem, testScope, 1, tier, []byte("x"), 1, w.admins(), w.sa); !errors.Is(err, ErrTier) {
			t.Fatalf("tier %d: %v", tier, err)
		}
	}
	if _, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("x"), 1, nil, w.sa); err == nil {
		t.Fatal("no admins accepted")
	}
	dup := []identity.Public{w.sa.Public(), w.sa.Public()}
	if _, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("x"), 1, dup, w.sa); err == nil {
		t.Fatal("duplicate admin accepted")
	}
	if _, err := NewVersion(testTeam, testItem, "", 1, TierStandard, []byte("x"), 1, w.admins(), w.sa); err == nil {
		t.Fatal("empty scope accepted")
	}
	for _, k := range []uint8{0, 4} {
		if _, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("x"), k, w.admins(), w.sa); !errors.Is(err, ErrBadVersion) {
			t.Fatalf("k %d of 3: %v", k, err)
		}
	}
}

func TestVersionMarshalStrict(t *testing.T) {
	w := newWorld(t)
	ver := w.version(t, 7, TierSensitive, []byte("content")).Version
	b := ver.Marshal()
	got, err := UnmarshalVersion(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Marshal(), b) {
		t.Fatal("not canonical")
	}
	if _, err := UnmarshalVersion(append(bytes.Clone(b), 0)); err == nil {
		t.Fatal("trailing accepted")
	}
	for i := 0; i < len(b); i += 97 {
		if _, err := UnmarshalVersion(b[:i]); err == nil {
			t.Fatalf("truncated at %d accepted", i)
		}
	}
}

// TestACommit (P6-15): a new version commits to its a_v (ACommitFor of
// the a its shares combine to); the commitment round-trips in the codec,
// right after WSum; a version whose ACommit byte is flipped fails its
// signature check.
func TestACommit(t *testing.T) {
	w := newWorld(t)
	b := w.version(t, 3, TierStandard, []byte("committed"))
	ver := b.Version
	a := keyOf(t, b, w.sa)
	if ver.ACommit != ACommitFor(testTeam, testItem, 3, a) || ver.ACommit == ([32]byte{}) {
		t.Fatal("the version does not commit to its a_v")
	}
	if ACommitFor(testTeam, testItem, 4, a) == ver.ACommit || ACommitFor(testTeam, [16]byte{9}, 3, a) == ver.ACommit {
		t.Fatal("the commitment is not bound to the item and version")
	}
	got, err := UnmarshalVersion(b.Signed.Body)
	if err != nil || got.ACommit != ver.ACommit || got.WSum != ver.WSum || got.Author != ver.Author {
		t.Fatalf("round trip: %v", err)
	}
	body := ver.Marshal()
	at := bytes.Index(body, ver.WSum[:]) + 32
	if !bytes.Equal(body[at:at+32], ver.ACommit[:]) {
		t.Fatal("ACommit is not encoded right after WSum")
	}
	flipped := b.Signed
	flipped.Body = bytes.Clone(flipped.Body)
	flipped.Body[at] ^= 1
	if v, err := UnmarshalVersion(flipped.Body); err != nil || v.ACommit == ver.ACommit {
		t.Fatalf("the flipped body: %v", err)
	}
	if _, err := VerifyStored(testTeam, flipped, w.sa.Public().Sign); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("a flipped commitment verifies: %v", err)
	}
	if _, err := VerifyStored(testTeam, b.Signed, w.sa.Public().Sign); err != nil {
		t.Fatal(err)
	}
	// A zero commitment is never made: the strict decoder refuses it
	// (review m3).
	zero := bytes.Clone(b.Signed.Body)
	clear(zero[at : at+32])
	if _, err := UnmarshalVersion(zero); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a zero commitment decodes: %v", err)
	}
}
