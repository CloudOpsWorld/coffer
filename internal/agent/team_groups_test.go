package agent

import (
	"testing"

	"coffer/internal/team/client"
	"coffer/internal/team/items"
	"coffer/internal/team/wire"
	"coffer/internal/vault"
)

// groupedApproval is the signed approval sa with its body moved to group
// (rekey 2) and grant id; the signature no longer holds, which loadGrant
// does not check (the client revalidates every grant at sync).
func groupedApproval(t *testing.T, signed []byte, grant [16]byte, group [16]byte) []byte {
	t.Helper()
	sa, err := wire.UnmarshalSigned(signed)
	if err != nil {
		t.Fatal(err)
	}
	app, err := items.UnmarshalApproval(sa.Body)
	if err != nil {
		t.Fatal(err)
	}
	app.GrantID, app.Group, app.GroupRekey, app.GroupKeyHash = grant, group, 2, [32]byte{0x5a}
	sa.Body = app.Marshal()
	return sa.Marshal()
}

// preGroupApproval is the signed approval with its body in the format
// before the group fields (P3-2): 52 bytes shorter.
func preGroupApproval(t *testing.T, signed []byte) []byte {
	t.Helper()
	sa, err := wire.UnmarshalSigned(signed)
	if err != nil {
		t.Fatal(err)
	}
	app, err := items.UnmarshalApproval(sa.Body)
	if err != nil {
		t.Fatal(err)
	}
	full := app.Marshal()
	var suf wire.Enc
	suf.Bytes(app.ReasonC)
	suf.Fixed(app.Approver[:])
	suf.Bytes(app.ShareToGrantee)
	tail := suf.Out()
	sa.Body = append(append([]byte{}, full[:len(full)-52-len(tail)]...), tail...)
	if _, err := items.UnmarshalApproval(sa.Body); err == nil {
		t.Fatal("the pre-group body decodes")
	}
	return sa.Marshal()
}

// loadGrantNamed runs loadGrant on carol's grant item for id (nil, false
// when there is none or it was dropped).
func loadGrantNamed(t *testing.T, w *teamWorld, id [16]byte) (*client.Grant, bool) {
	t.Helper()
	e := w.env["carol"]
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	for _, it := range e.srv.v.Items() {
		if it.Type != vault.TypeTeamGrant || it.Name != teamGrantPrefix+hexID(id) {
			continue
		}
		return loadGrant(e.srv.v, it)
	}
	t.Fatalf("no grant item for %x", id)
	return nil, false
}

func hexID(id [16]byte) string {
	const digits = "0123456789abcdef"
	b := make([]byte, 32)
	for i, c := range id {
		b[2*i], b[2*i+1] = digits[c>>4], digits[c&15]
	}
	return string(b)
}

// TestLoadGrantGroupRoundTrip (PF3-7): a group grant persisted by
// teamPersistLocked loads back with its Group (from its approvals); a
// grant item whose approvals name different groups is dropped (the
// pre-group format: TestLoadGrantOldFormatDropped).
func TestLoadGrantGroupRoundTrip(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db", "hunter2")
	w.grant("carol", item, "1h", "0")
	e := w.env["carol"]
	group := [16]byte{0xa0, 1}
	gid := [16]byte{0x9e, 1}
	mixed := [16]byte{0x9e, 2}

	e.srv.mu.Lock()
	ts := e.srv.team
	g := ts.c.Cache().List()[0]
	gg := g
	gg.GrantID, gg.Group = gid, group
	gg.Approvals = [][]byte{groupedApproval(t, g.Approvals[0], gid, group)}
	gg.A, gg.SealedW = nil, nil
	ts.c.Cache().Put(gg)
	err := e.srv.teamPersistLocked(e.srv.v, ts)
	// Two approvals of one grant, of two groups.
	if err == nil {
		err = putInternal(e.srv.v, nil, teamGrantPrefix+hexID(mixed), vault.TypeTeamGrant, map[string][]byte{
			"approval": b64(encodeGrantList([][]byte{groupedApproval(t, g.Approvals[0], mixed, group),
				groupedApproval(t, g.Approvals[0], mixed, [16]byte{0xa0, 2})})),
			"envelopes": b64(encodeGrantList([][]byte{g.Envelopes[0], g.Envelopes[0]})), "version": g.Version})
	}
	if err == nil {
		err = saveVault(e.srv.v)
	}
	e.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	lg, _ := loadGrantNamed(t, w, gid)
	if lg == nil || lg.Group != group || lg.GrantID != gid {
		t.Fatalf("the group grant after a reload: %+v", lg)
	}
	if lg, _ := loadGrantNamed(t, w, g.GrantID); lg == nil || lg.Group != ([16]byte{}) {
		t.Fatalf("the personal grant after a reload: %+v", lg)
	}
	if lg, _ := loadGrantNamed(t, w, mixed); lg != nil {
		t.Fatal("a grant whose approvals name two groups was loaded")
	}
}
