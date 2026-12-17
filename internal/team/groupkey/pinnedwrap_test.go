package groupkey

import (
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// TestVerifyPinnedWrapRefuses (follow-up B6): the refusal branches of
// VerifyPinnedWrap, on the state where the wrap's key is pinned and its
// wrapper (m1) has left the group (rekey 1). Two branches are covered in
// TestPinnedKey instead: a wrap for another member (ErrNotMember) and a
// key not older than the group's current one (ErrNotPinned); so is the
// accepted case.
func TestVerifyPinnedWrapRefuses(t *testing.T) {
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
	left := withGroup(w.st, testGroup, func(g *teamlog.Group) { delete(g.Members, kid(w.m1)); g.Rekey = 1 })
	if _, err := VerifyPinnedWrap(left, k, ws, kid(w.m2)); err != nil {
		t.Fatalf("the honest pinned wrap: %v", err)
	}
	other := left.Clone()
	other.TeamID[0] ^= 1
	otherK := k
	otherK.TeamID = other.TeamID
	otherWS := resignWrap(t, w, ws, func(x *Wrap) { x.TeamID = other.TeamID; x.KeyHash = otherK.Hash() })
	gone := left.Clone()
	delete(gone.Groups, testGroup)
	deleted := withGroup(left, testGroup, func(g *teamlog.Group) { g.Deleted = true })
	another := k
	another.Rekey = 0
	another.Public = append([]byte{}, k.Public...)
	another.Public[0] ^= 1 // another key at the same count: another hash
	byM3 := ws
	byM3.Signer = kid(w.m3)
	badSig := ws
	badSig.Sig = append([]byte{}, ws.Sig...)
	badSig.Sig[0] ^= 1
	domain := ws
	domain.Domain = DomainKey
	body := ws
	body.Body = append([]byte{}, ws.Body...)
	body.Body = body.Body[:len(body.Body)-1]
	cases := []struct {
		name string
		st   *teamlog.State
		k    Key
		s    wire.Signed
		want error
		msg  string // names the branch
	}{
		{"no team state", nil, k, ws, ErrMalformed, "no team state"},
		{"the wrong domain", left, k, domain, ErrMalformed, "wrap domain"},
		{"a malformed body", left, k, body, ErrMalformed, "truncated"},
		{"a wrap naming another key", left, another, ws, ErrMalformed, "names another key"},
		{"a key of another team", left, otherK, otherWS, ErrMalformed, "wrap of another team"},
		{"a group no longer in the state", gone, k, ws, ErrNotMember, "no live group"},
		{"a deleted group", deleted, k, ws, ErrNotMember, "no live group"},
		{"a signer other than the wrapper", left, k, byM3, ErrMalformed, "other than its wrapper"},
		{"a bad signature by a wrapper still in the team", left, k, badSig, ErrMalformed, "bad signature"},
	}
	for _, c := range cases {
		if _, err := VerifyPinnedWrap(c.st, c.k, c.s, kid(w.m2)); !errors.Is(err, c.want) || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v, want %v (%s)", c.name, err, c.want, c.msg)
		}
	}
}

// resignWrap is ws's wrap changed by f, signed again by its wrapper m1.
func resignWrap(t *testing.T, w *world, ws wire.Signed, f func(*Wrap)) wire.Signed {
	t.Helper()
	x, err := UnmarshalWrap(ws.Body)
	if err != nil {
		t.Fatal(err)
	}
	f(&x)
	return wire.Sign(w.m1.Sign, DomainWrap, x.Marshal())
}
