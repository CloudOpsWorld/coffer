package agent

import (
	"bytes"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"coffer/internal/hw/soft"
	"coffer/internal/team/client"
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

// maxApproval is a signed approval of grant (rid, item 2, V 1, grantee)
// by by, of exactly items.MaxSignedApproval bytes: the longest scope and
// reason ciphertext.
func maxApproval(t *testing.T, team [16]byte, by *identity.Identity, grantee [32]byte, rid [16]byte, share int) []byte {
	t.Helper()
	app := items.Approval{RequestID: rid, TeamID: team, ItemID: [16]byte{2}, V: 1, Tier: items.TierStandard,
		Scope: strings.Repeat("s", 256), Grantee: grantee, K: 2, NotBefore: 1, NotAfter: 1 << 40, Rights: items.RightsUse,
		Approver: wire.KeyID(by.Public().Sign), ShareToGrantee: make([]byte, share)}
	app.GrantID = items.GrantIDFor(team, rid, app.ItemID, app.Grantee, app.V)
	base := len(wire.Sign(by.Sign, items.DomainApproval, app.Marshal()).Marshal())
	app.ReasonC = bytes.Repeat([]byte{0xc1}, items.MaxSignedApproval-base)
	b := wire.Sign(by.Sign, items.DomainApproval, app.Marshal()).Marshal()
	if len(b) != items.MaxSignedApproval {
		t.Fatalf("approval %d bytes, want %d", len(b), items.MaxSignedApproval)
	}
	if _, err := items.UnmarshalApproval(app.Marshal()); err != nil {
		t.Fatal(err)
	}
	return b
}

// TestTeamPersistGrants (review I-1): a grant of items.MaxShares maximal
// approvals, each with this member's maximal envelope list, persists and
// reloads; a grant item that cannot be written does not stop the others,
// and its failure is returned.
func TestTeamPersistGrants(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	e := w.env["alice"]
	share := len(mustApprovalShare(t))
	team := [16]byte{7}
	grantee := [32]byte{8}
	rid := [16]byte{9}
	big := client.Grant{ItemID: [16]byte{2}, V: 1, Scope: "s", Tier: uint8(items.TierStandard), Rights: items.RightsUse,
		Uses: 1, NotAfter: 1 << 40, Version: []byte("version")}
	for range items.MaxShares {
		id, err := identity.New(team)
		if err != nil {
			t.Fatal(err)
		}
		big.Approvals = append(big.Approvals, maxApproval(t, team, id, grantee, rid, share))
		big.Envelopes = append(big.Envelopes, bytes.Repeat([]byte{0xe5}, myEnvelopesSize))
		id.Wipe()
	}
	big.GrantID = items.GrantIDFor(team, rid, big.ItemID, grantee, big.V)
	small := client.Grant{GrantID: [16]byte{0xaa}, ItemID: [16]byte{3}, V: 1, Uses: 1, NotAfter: 1 << 40,
		Approvals: [][]byte{big.Approvals[0]}, Envelopes: [][]byte{nil}, Version: []byte("v")}
	// A version over the vault's 1 MiB file cap: this grant's item cannot
	// be written.
	bad := client.Grant{GrantID: [16]byte{0xbb}, ItemID: [16]byte{4}, V: 1, Uses: 1, NotAfter: 1 << 40,
		Approvals: [][]byte{big.Approvals[0]}, Envelopes: [][]byte{nil}, Version: make([]byte, vault.MaxFileValue+1)}

	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	ts := e.srv.team
	for _, g := range []client.Grant{big, small, bad} {
		ts.c.Cache().Put(g)
	}
	err := e.srv.teamPersistLocked(e.srv.v, ts)
	if err == nil || !strings.Contains(err.Error(), "team grant bb") {
		t.Fatalf("persist with an unwritable grant: %v", err)
	}
	for _, g := range []client.Grant{big, small} {
		it, gerr := e.srv.v.Get(teamGrantPrefix + hex.EncodeToString(g.GrantID[:]))
		if gerr != nil {
			t.Fatalf("grant %x not persisted beside the failing one: %v", g.GrantID[:1], gerr)
		}
		got, _ := loadGrant(e.srv.v, it)
		if got == nil || len(got.Approvals) != len(g.Approvals) || len(got.Envelopes) != len(g.Approvals) {
			t.Fatalf("grant %x does not reload", g.GrantID[:1])
		}
		for i := range g.Approvals {
			if !bytes.Equal(got.Approvals[i], g.Approvals[i]) || !bytes.Equal(got.Envelopes[i], g.Envelopes[i]) {
				t.Fatalf("grant %x approval %d differs after reload", g.GrantID[:1], i)
			}
		}
	}
	if _, gerr := e.srv.v.Get(teamGrantPrefix + hex.EncodeToString(bad.GrantID[:])); gerr == nil {
		t.Fatal("the unwritable grant was stored")
	}
	// The failure is retried, and once the grant is gone persisting is
	// clean.
	if err := e.srv.teamPersistLocked(e.srv.v, ts); err == nil {
		t.Fatal("the failing grant was not retried")
	}
	ts.c.Cache().Remove(bad.GrantID)
	if err := e.srv.teamPersistLocked(e.srv.v, ts); err != nil {
		t.Fatalf("persist after the bad grant went: %v", err)
	}
}

// TestLoadGrantTextFields: a grant item written before the approval and
// envelopes fields became files (text fields, a plan-1 value) is dropped,
// and the rest of the vault loads.
func TestLoadGrantTextFields(t *testing.T) {
	dir := t.TempDir()
	v, rk, err := vault.Create(filepath.Join(dir, "v.coffer"), pass, soft.NewNone(), soft.NewCounter(dir))
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	defer v.Close()
	text := func(n string) vault.Field {
		return vault.Field{Name: n, Kind: vault.KindText, Level: vault.LevelSecret}
	}
	old := vault.Item{Name: teamGrantPrefix + "00", Type: vault.TypeTeamGrant,
		Fields: []vault.Field{text("approval"), text("envelopes"), {Name: "version", Kind: vault.KindFile, Level: vault.LevelSecret, FileName: "version.bin"}}}
	if err := v.Put(old, map[string][]byte{"approval": b64([]byte("one signed approval")), "envelopes": b64([]byte{0, 0, 0, 0}), "version": []byte("v")}); err != nil {
		t.Fatal(err)
	}
	it, err := v.Get(old.Name)
	if err != nil {
		t.Fatal(err)
	}
	if g, _ := loadGrant(v, it); g != nil {
		t.Fatal("a text-field grant item loaded")
	}
}

// TestUnlimitedGrantAfterRelock: an unlimited grant stored before its
// first use (no cached parts) still opens after a lock and unlock: its
// absent parts load as none, not as empty parts.
func TestUnlimitedGrantAfterRelock(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db", "hunter2")
	w.grant("carol", item, "1h", "0")
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.cl["carol"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	w.sync("carol")
	if sec := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(sec) != string(tcontent("hunter2")) {
		t.Fatalf("team-get after the relock: %q", sec)
	}
}
