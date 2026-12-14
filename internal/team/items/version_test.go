package items

import (
	"bytes"
	"errors"
	"testing"

	"coffer/internal/team/identity"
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

func (w *world) version(t testing.TB, v uint64, tier Tier, content []byte) Version {
	t.Helper()
	ver, err := NewVersion(testTeam, testItem, testScope, v, tier, content, w.admins(), w.sa)
	if err != nil {
		t.Fatal(err)
	}
	return ver
}

func TestVersionRoundTrip(t *testing.T) {
	w := newWorld(t)
	content := []byte("hunter2 and a long secret")
	for _, tier := range []Tier{TierStandard, TierSensitive} {
		ver := w.version(t, 1, tier, content)
		if len(ver.Shares) != 3 {
			t.Fatalf("shares: %d", len(ver.Shares))
		}
		if bytes.Contains(ver.Ciphertext, content) {
			t.Fatal("content in clear")
		}
		for _, adm := range []*identity.Identity{w.ta1, w.ta2, w.sa} {
			a, err := ShareOf(ver, adm)
			if err != nil {
				t.Fatal(err)
			}
			got, err := OpenVersion(ver, a, ver.W)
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
	ver := w.version(t, 4, TierSensitive, []byte("content"))
	a, err := ShareOf(ver, w.ta1)
	if err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*Version){
		"tier":    func(v *Version) { v.Tier = TierStandard },
		"version": func(v *Version) { v.V = 5 },
		"item":    func(v *Version) { v.ItemID[0] ^= 1 },
		"team":    func(v *Version) { v.TeamID[0] ^= 1 },
		"scope":   func(v *Version) { v.Scope = "eng" },
	}
	for name, f := range mut {
		c := ver
		f(&c)
		if _, err := OpenVersion(c, a, ver.W); !errors.Is(err, ErrOpen) {
			t.Errorf("%s changed: err = %v, want ErrOpen", name, err)
		}
	}
	// The share itself is bound to the version context.
	c := ver
	c.V = 5
	if _, err := ShareOf(c, w.ta1); !errors.Is(err, ErrOpen) {
		t.Errorf("share opened under another version: %v", err)
	}
}

func TestNewVersionFreshKeys(t *testing.T) {
	w := newWorld(t)
	v1 := w.version(t, 1, TierStandard, []byte("same"))
	v2 := w.version(t, 1, TierStandard, []byte("same"))
	if bytes.Equal(v1.W, v2.W) || bytes.Equal(v1.Ciphertext, v2.Ciphertext) {
		t.Fatal("W or ciphertext repeated")
	}
	a1, _ := ShareOf(v1, w.sa)
	a2, _ := ShareOf(v2, w.sa)
	if bytes.Equal(a1, a2) {
		t.Fatal("a repeated")
	}
	for k, s := range v1.Shares {
		if bytes.Equal(s, v2.Shares[k]) {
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
	if _, err := NewVersion(testTeam, testItem, testScope, 1, TierTop, []byte("x"), w.admins(), w.sa); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("top: %v", err)
	}
	for _, tier := range []Tier{0, 4, 255} {
		if _, err := NewVersion(testTeam, testItem, testScope, 1, tier, []byte("x"), w.admins(), w.sa); !errors.Is(err, ErrTier) {
			t.Fatalf("tier %d: %v", tier, err)
		}
	}
	if _, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("x"), nil, w.sa); err == nil {
		t.Fatal("no admins accepted")
	}
	dup := []identity.Public{w.sa.Public(), w.sa.Public()}
	if _, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("x"), dup, w.sa); err == nil {
		t.Fatal("duplicate admin accepted")
	}
	if _, err := NewVersion(testTeam, testItem, "", 1, TierStandard, []byte("x"), w.admins(), w.sa); err == nil {
		t.Fatal("empty scope accepted")
	}
}

func TestVersionSignVerify(t *testing.T) {
	w := newWorld(t)
	ver := w.version(t, 1, TierStandard, []byte("content"))
	s, err := ver.Sign(w.sa)
	if err != nil {
		t.Fatal(err)
	}
	if s.Domain != DomainVersion {
		t.Fatalf("domain %q", s.Domain)
	}
	if bytes.Contains(s.Body, ver.W) {
		t.Fatal("signed body carries W")
	}
	got, err := VerifyVersion(w.st, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.W != nil || got.WSum != ver.WSum || got.V != 1 || got.Scope != testScope || len(got.Shares) != 3 {
		t.Fatalf("decoded %+v", got)
	}
	// Admin with W from the server opens the verified version.
	a, _ := ShareOf(got, w.ta2)
	if err := CheckW(got, ver.W); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVersion(got, a, ver.W); err != nil {
		t.Fatal(err)
	}

	// Wrong domain.
	bad := wire.Sign(w.sa.Sign, "item/approval", s.Body)
	if _, err := VerifyVersion(w.st, bad, nil); err == nil {
		t.Fatal("wrong domain accepted")
	}
	// Author not an admin of the scope, and no edit grant.
	ver2, err := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("c"), w.admins(), w.m1)
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := ver2.Sign(w.m1)
	if _, err := VerifyVersion(w.st, s2, nil); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("member author: %v", err)
	}
	// Signer is not the author.
	s3 := wire.Sign(w.ta1.Sign, DomainVersion, s.Body)
	if _, err := VerifyVersion(w.st, s3, nil); err == nil {
		t.Fatal("signer != author accepted")
	}
	// Share to a non-admin.
	ver4, _ := NewVersion(testTeam, testItem, testScope, 1, TierStandard, []byte("c"), []identity.Public{w.sa.Public(), w.m1.Public()}, w.sa)
	s4, _ := ver4.Sign(w.sa)
	if _, err := VerifyVersion(w.st, s4, nil); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("share to member: %v", err)
	}
	// Another team.
	st := w.st.Clone()
	st.TeamID[0] ^= 1
	if _, err := VerifyVersion(st, s, nil); err == nil {
		t.Fatal("other team accepted")
	}
	// Unknown scope.
	st = w.st.Clone()
	delete(st.Scopes, testScope)
	if _, err := VerifyVersion(st, s, nil); err == nil {
		t.Fatal("unknown scope accepted")
	}
	// Sign refuses an identity that is not the author.
	if _, err := ver.Sign(w.ta1); err == nil {
		t.Fatal("Sign by non-author")
	}
	// W that does not match the commitment.
	wrong := bytes.Clone(ver.W)
	wrong[len(wrong)-1] ^= 1
	if err := CheckW(got, wrong); err == nil {
		t.Fatal("CheckW accepted a changed W")
	}
}

func TestVersionEditByGrantee(t *testing.T) {
	w := newWorld(t)
	ver2, err := NewVersion(testTeam, testItem, testScope, 2, TierStandard, []byte("edit"), w.admins(), w.m1)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := ver2.Sign(w.m1)
	edit := Approval{ItemID: testItem, V: 1, Grantee: kid(w.m1), Rights: RightsEdit, Uses: 1, Approver: kid(w.sa)}
	if _, err := VerifyVersion(w.st, s, &edit); err != nil {
		t.Fatalf("edit grant: %v", err)
	}
	use := edit
	use.Rights = RightsUse
	if _, err := VerifyVersion(w.st, s, &use); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("use-only grant: %v", err)
	}
	other := edit
	other.V = 2
	if _, err := VerifyVersion(w.st, s, &other); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("grant for wrong version: %v", err)
	}
	someone := edit
	someone.Grantee = kid(w.m2)
	if _, err := VerifyVersion(w.st, s, &someone); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("grant for someone else: %v", err)
	}
}

func TestVersionMarshalStrict(t *testing.T) {
	w := newWorld(t)
	ver := w.version(t, 7, TierSensitive, []byte("content"))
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
