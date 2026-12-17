package server

import (
	"slices"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// TestEventsCorroborated (T11-1): an audit event is recorded under the
// item, grant and version it names only when the server can corroborate
// them: the member holds that grant of that item and version, or fetched
// or requested that version. A member flooding events about another
// member's item, naming the item, a version, or a grant that is not its
// own, leaves that item's report unchanged; each event is still its own
// (by member).
func TestEventsCorroborated(t *testing.T) {
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	f.addMember(f.m3, "m3", "ops")
	g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), time.Hour) // m2's grant
	f.release(g)
	f.publishChain()
	byItem := chain.Filter{By: chain.ByItem, Item: dbItem}
	before := f.chainRecordsOf(f.f1, byItem)

	event := func(id *identity.Identity, a proto.AuditEvent) uint64 {
		t.Helper()
		b := wire.Sign(id.Sign, proto.DomainAudit, a.Marshal()).Marshal()
		resp := f.ok(f.sess(id), proto.TypePostAudit, proto.Blob{Data: b}.Marshal())
		x, err := proto.UnmarshalIndex(resp)
		if err != nil {
			t.Fatal(err)
		}
		return x.Index
	}
	var forged []uint64
	for i := range 40 {
		a := proto.AuditEvent{Kind: "team-use", ItemID: dbItem, V: 1, Time: int64(i)}
		switch i % 4 {
		case 1:
			a.GrantID = g // m2's grant
		case 2:
			a.V = 2 // a version that does not exist
		case 3:
			a.GrantID, a.V = g, 7
		}
		forged = append(forged, event(f.m3, a))
	}
	own := event(f.m2, proto.AuditEvent{Kind: "team-use", ItemID: dbItem, GrantID: g, V: 1}) // its own grant
	f.publishChain()
	after := f.chainRecordsOf(f.f1, byItem)
	if want := append(slices.Clone(before.idx), own); !slices.Equal(after.idx, want) {
		t.Fatalf("by item: %v, want %v (forged %v)", after.idx, want, forged)
	}
	if r := f.chainRecs(own)[0]; r.Item != dbItem || r.Grant != g || r.V != 1 {
		t.Fatalf("m2's own event: %+v", r)
	}
	for _, r := range f.chainRecs(forged[0]) {
		if r.Actor != kid(f.m3) {
			continue
		}
		if r.Kind == chain.KindEvent && (r.Item != ([16]byte{}) || r.Grant != ([16]byte{}) || r.V != 0) {
			t.Fatalf("m3's event recorded under %x/%x/%d", r.Item, r.Grant, r.V)
		}
	}
	by3 := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByMember, Member: kid(f.m3)})
	for _, i := range forged {
		if !slices.Contains(by3.idx, i) {
			t.Fatalf("m3's event %d not in its own record", i)
		}
	}
	// A version fetched corroborates an event with no grant named.
	f.s.mu.Lock()
	f.s.chainIdx.touched[memberV{kid(f.m3), dbItem, 1}] |= touchFetched
	f.s.mu.Unlock()
	i := event(f.m3, proto.AuditEvent{Kind: "team-use", ItemID: dbItem, GrantID: g, V: 1})
	if r := f.chainRecs(i)[0]; r.Item != dbItem || r.Grant != ([16]byte{}) || r.V != 1 {
		t.Fatalf("a fetched version's event: %+v", r)
	}
}
