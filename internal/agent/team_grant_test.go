package agent

import (
	"bytes"
	"path/filepath"
	"testing"

	"coffer/internal/hw/soft"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/wire"
	"coffer/internal/vault"
)

func TestGrantListCodec(t *testing.T) {
	l := [][]byte{[]byte("a"), nil, bytes.Repeat([]byte{7}, 10)}
	got, ok := decodeGrantList(encodeGrantList(l), 10)
	if !ok || len(got) != 3 || string(got[0]) != "a" || len(got[1]) != 0 || len(got[2]) != 10 {
		t.Fatalf("round trip: %q %v", got, ok)
	}
	for name, b := range map[string][]byte{
		"empty input":  nil,
		"no elements":  encodeGrantList(nil),
		"trailing":     append(encodeGrantList(l), 0),
		"truncated":    encodeGrantList(l)[:5],
		"element long": encodeGrantList([][]byte{make([]byte, 11)}),
	} {
		if _, ok := decodeGrantList(b, 10); ok {
			t.Errorf("%s accepted", name)
		}
	}
	over := make([][]byte, items.MaxShares+1)
	if _, ok := decodeGrantList(encodeGrantList(over), 10); ok {
		t.Error("over MaxShares elements accepted")
	}
}

// TestLoadGrantItems: a grant item holds the approval list and the
// parallel envelope lists; the grant runs to the earliest NotAfter. An
// item that does not decode (a plan-1 item, say) is dropped (P2-1).
func TestLoadGrantItems(t *testing.T) {
	dir := t.TempDir()
	v, rk, err := vault.Create(filepath.Join(dir, "v.coffer"), pass, soft.NewNone(), soft.NewCounter(dir))
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	defer v.Close()
	team := [16]byte{1}
	ids := make([]*identity.Identity, 3)
	for i := range ids {
		if ids[i], err = identity.New(team); err != nil {
			t.Fatal(err)
		}
		defer ids[i].Wipe()
	}
	sign := func(by *identity.Identity, rid [16]byte, notAfter int64) []byte {
		app := items.Approval{RequestID: rid, TeamID: team, ItemID: [16]byte{2}, V: 1, Tier: items.TierStandard, Scope: "ops",
			Grantee: wire.KeyID(ids[2].Public().Sign), K: 2, NotBefore: 1, NotAfter: notAfter, Rights: items.RightsUse,
			Approver: wire.KeyID(by.Public().Sign), ShareToGrantee: make([]byte, len(mustApprovalShare(t)))}
		app.GrantID = items.GrantIDFor(team, rid, app.ItemID, app.Grantee, app.V)
		return wire.Sign(by.Sign, items.DomainApproval, app.Marshal()).Marshal()
	}
	a1, a2 := sign(ids[0], [16]byte{3}, 100), sign(ids[1], [16]byte{3}, 50)
	other := sign(ids[1], [16]byte{4}, 50)
	put := func(name string, vals map[string][]byte) vault.Item {
		t.Helper()
		if err := putInternal(v, nil, name, vault.TypeTeamGrant, vals); err != nil {
			t.Fatal(err)
		}
		it, err := v.Get(name)
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	list := func(l ...[]byte) []byte { return b64(encodeGrantList(l)) }
	env := []byte("envelopes of one approval")

	it := put("good", map[string][]byte{"approval": list(a1, a2), "envelopes": list(env, nil), "version": []byte("v")})
	g, _ := loadGrant(v, it)
	if g == nil || len(g.Approvals) != 2 || g.NotAfter != 50 || len(g.Envelopes) != 2 || !bytes.Equal(g.Envelopes[0], env) ||
		g.GrantID != items.GrantIDFor(team, [16]byte{3}, [16]byte{2}, wire.KeyID(ids[2].Public().Sign), 1) {
		t.Fatalf("loaded %+v", g)
	}
	for name, vals := range map[string]map[string][]byte{
		"plan-1 item":            {"approval": b64(a1), "envelopes": b64([]byte{0, 0, 0, 0}), "version": []byte("v")},
		"no envelopes":           {"approval": list(a1), "version": []byte("v")},
		"envelopes not parallel": {"approval": list(a1, a2), "envelopes": list(nil), "version": []byte("v")},
		"two grant ids":          {"approval": list(a1, other), "envelopes": list(nil, nil), "version": []byte("v")},
		"not an approval":        {"approval": list([]byte("junk")), "envelopes": list(nil), "version": []byte("v")},
		"no version":             {"approval": list(a1), "envelopes": list(nil)},
	} {
		if g, _ := loadGrant(v, put(name, vals)); g != nil {
			t.Errorf("%s loaded", name)
		}
	}
}

// mustApprovalShare is the size an approval's sealed share has.
func mustApprovalShare(t *testing.T) []byte {
	t.Helper()
	id, err := identity.New([16]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	defer id.Wipe()
	s, err := identity.SealTo(id.Public().Enc, "x", make([]byte, 33))
	if err != nil {
		t.Fatal(err)
	}
	return s
}
