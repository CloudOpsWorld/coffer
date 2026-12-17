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

// TestItemEventsCapped (T11-7): a member's events about an item version
// it holds a grant of are indexed under that item only up to
// maxItemEvents an event window; the rest are recorded by member only.
// The count is the chain's: a restart rebuilds it, and a new window
// starts it again.
func TestItemEventsCapped(t *testing.T) {
	defer func(n uint16) { maxItemEvents = n }(maxItemEvents)
	maxItemEvents = 3
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), 72*time.Hour)
	f.release(g)
	var posted []uint64
	post := func() chain.Record {
		t.Helper()
		a := proto.AuditEvent{Kind: "team-use", ItemID: dbItem, GrantID: g, V: 1, Time: f.clk.Now().Unix()}
		b := wire.Sign(f.m2.Sign, proto.DomainAudit, a.Marshal()).Marshal()
		x, err := proto.UnmarshalIndex(f.ok(f.sess(f.m2), proto.TypePostAudit, proto.Blob{Data: b}.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		posted = append(posted, x.Index)
		return f.chainRecs(x.Index)[0]
	}
	for k := range 5 {
		r := post()
		if k < 3 && (r.Item != dbItem || r.Grant != g || r.V != 1) {
			t.Fatalf("event %d (under the cap) recorded under %x/%x/%d", k, r.Item, r.Grant, r.V)
		}
		if k >= 3 && (r.Item != ([16]byte{}) || r.Grant != ([16]byte{}) || r.V != 0) {
			t.Fatalf("event %d (past the cap) recorded under %x/%x/%d", k, r.Item, r.Grant, r.V)
		}
	}
	f.reopen()
	if r := post(); r.Item != ([16]byte{}) {
		t.Fatalf("after a restart, an event past the cap is recorded under %x", r.Item)
	}
	f.clk.Add(eventWindow)
	if r := post(); r.Item != dbItem {
		t.Fatal("an event in the next window is not recorded under its item")
	}
	f.publishChain()
	byItem := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByItem, Item: dbItem})
	byMember := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByMember, Member: kid(f.m2)})
	for k, i := range posted {
		if in := slices.Contains(byItem.idx, i); in != (k < 3 || k == 6) {
			t.Fatalf("event %d (index %d) in the item's report: %v", k, i, in)
		}
		if !slices.Contains(byMember.idx, i) {
			t.Fatalf("event %d (index %d) not in the member's report", k, i)
		}
	}
}

// TestItemEventsLifetimeCapped (T12-3): besides the cap per event window,
// at most maxItemEventsAll of a member's events are indexed under one
// item version in all, whatever the windows; a restart rebuilds the
// count from the chain. The rest are recorded by member only.
func TestItemEventsLifetimeCapped(t *testing.T) {
	defer func(n, all uint16) { maxItemEvents, maxItemEventsAll = n, all }(maxItemEvents, maxItemEventsAll)
	maxItemEvents, maxItemEventsAll = 2, 3
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), 30*24*time.Hour)
	f.release(g)
	var posted []uint64
	var want []bool
	post := func(indexed bool) {
		t.Helper()
		a := proto.AuditEvent{Kind: "team-use", ItemID: dbItem, GrantID: g, V: 1, Time: f.clk.Now().Unix()}
		b := wire.Sign(f.m2.Sign, proto.DomainAudit, a.Marshal()).Marshal()
		x, err := proto.UnmarshalIndex(f.ok(f.sess(f.m2), proto.TypePostAudit, proto.Blob{Data: b}.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		if r := f.chainRecs(x.Index)[0]; (r.Item == dbItem) != indexed {
			t.Fatalf("event %d: recorded under %x, want indexed %v", len(posted), r.Item, indexed)
		}
		posted, want = append(posted, x.Index), append(want, indexed)
	}
	post(true)
	post(true)
	post(false) // the window's cap
	f.clk.Add(eventWindow)
	post(true)
	post(false) // the lifetime cap
	f.reopen()
	f.clk.Add(eventWindow)
	post(false) // a new window, after a restart: still the lifetime cap
	f.publishChain()
	byItem := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByItem, Item: dbItem})
	byMember := f.chainRecordsOf(f.f1, chain.Filter{By: chain.ByMember, Member: kid(f.m2)})
	for k, i := range posted {
		if slices.Contains(byItem.idx, i) != want[k] || !slices.Contains(byMember.idx, i) {
			t.Fatalf("event %d (index %d): in the item's report %v (want %v), in the member's %v", k, i,
				slices.Contains(byItem.idx, i), want[k], slices.Contains(byMember.idx, i))
		}
	}
}
