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

// eventPoster posts m2's audit events on version 1 of dbItem under its
// grant g, and keeps their indices.
type eventPoster struct {
	f      *fx
	g      [16]byte
	posted []uint64
}

func (e *eventPoster) post() uint64 {
	e.f.t.Helper()
	a := proto.AuditEvent{Kind: "team-use", ItemID: dbItem, GrantID: e.g, V: 1, Time: e.f.clk.Now().Unix()}
	b := wire.Sign(e.f.m2.Sign, proto.DomainAudit, a.Marshal()).Marshal()
	x, err := proto.UnmarshalIndex(e.f.ok(e.f.sess(e.f.m2), proto.TypePostAudit, proto.Blob{Data: b}.Marshal()))
	if err != nil {
		e.f.t.Fatal(err)
	}
	if r := e.f.chainRecs(x.Index)[0]; r.Item != dbItem || r.Grant != e.g || r.V != 1 {
		e.f.t.Fatalf("event %d recorded under %x/%x/%d", len(e.posted), r.Item, r.Grant, r.V)
	}
	e.posted = append(e.posted, x.Index)
	return x.Index
}

// indexed reports whether event i is indexed under dbItem.
func (e *eventPoster) indexed(i uint64) bool {
	e.f.s.mu.Lock()
	defer e.f.s.mu.Unlock()
	return slices.Contains(e.f.s.chainIdx.byItem[dbItem], i)
}

// newEventPoster is a fixture whose m2 holds a released grant of dbItem
// for life.
func newEventPoster(t *testing.T, life time.Duration) *eventPoster {
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), life)
	f.release(g)
	return &eventPoster{f: f, g: g}
}

// check checks, at a newly published head, that the events want marks
// (by index in e.posted) are in the item's report as records and the rest
// in its capped rows (T12-5), wantRows of them, every one in the
// member's report.
func (e *eventPoster) check(want []bool, wantRows int) pagedRecords {
	e.f.t.Helper()
	e.f.publishChain()
	byItem := e.f.chainRecordsOf(e.f.f1, chain.Filter{By: chain.ByItem, Item: dbItem})
	byMember := e.f.chainRecordsOf(e.f.f1, chain.Filter{By: chain.ByMember, Member: kid(e.f.m2)})
	over := 0
	for k, i := range e.posted {
		if in := slices.Contains(byItem.idx, i); in != want[k] || e.indexed(i) != want[k] || !slices.Contains(byMember.idx, i) {
			e.f.t.Fatalf("event %d (index %d): in the item's report %v (want %v), in the member's %v", k, i, in, want[k], slices.Contains(byMember.idx, i))
		}
		if !want[k] {
			over++
		}
	}
	if got := byItem.capped[memberV{kid(e.f.m2), dbItem, 1}]; int(got) != over || len(byItem.cappedAt) != wantRows {
		e.f.t.Fatalf("capped rows: %d events in %d rows (%v), want %d in %d", got, len(byItem.cappedAt), byItem.cappedAt, over, wantRows)
	}
	return byItem
}

// TestItemEventsCapped (T11-7, T12-5): at most maxItemEvents of a
// member's events on one item version are indexed under the item in an
// eventWindow; the rest are indexed under the member, still naming
// their item, grant and version, and the item's report sums them in a
// capped row. A restart decides the same from the chain.
func TestItemEventsCapped(t *testing.T) {
	defer func(n uint16) { maxItemEvents = n }(maxItemEvents)
	maxItemEvents = 3
	e := newEventPoster(t, 72*time.Hour)
	want := []bool{true, true, true, false, false}
	for range 5 {
		e.post()
	}
	e.f.reopen()
	e.post()
	want = append(want, false)
	e.f.clk.Add(eventWindow)
	e.post()
	want = append(want, true)
	e.check(want, 1)
}

// TestItemEventsLifetimeCapped (T12-3): besides the cap per event window,
// at most maxItemEventsAll of a member's events are indexed under one
// item version in all, whatever the windows; a restart rebuilds the
// count from the chain.
func TestItemEventsLifetimeCapped(t *testing.T) {
	defer func(n, all uint16) { maxItemEvents, maxItemEventsAll = n, all }(maxItemEvents, maxItemEventsAll)
	maxItemEvents, maxItemEventsAll = 2, 3
	e := newEventPoster(t, 30*24*time.Hour)
	e.post()
	e.post()
	e.post() // the window's cap
	e.f.clk.Add(eventWindow)
	e.post()
	e.post() // the lifetime cap
	e.f.reopen()
	e.f.clk.Add(eventWindow)
	e.post() // a new window, after a restart: still the lifetime cap
	e.check([]bool{true, true, false, true, false, false}, 1)
}

// TestItemEventsSlidingWindow (T12-6): the window is the 24 hours before
// each event, not the UTC day: maxItemEvents just before midnight cap
// the events just after it, until 24 hours after the first.
func TestItemEventsSlidingWindow(t *testing.T) {
	defer func(n uint16) { maxItemEvents = n }(maxItemEvents)
	maxItemEvents = 3
	e := newEventPoster(t, 72*time.Hour)
	now := e.f.clk.Now()
	e.f.clk.Add(now.UTC().Truncate(24*time.Hour).Add(24*time.Hour).Sub(now) - 10*time.Second) // 23:59:50 UTC
	first := e.f.clk.Now()
	for range 3 {
		e.post()
	}
	e.f.clk.Add(20 * time.Second) // 00:00:10, a new UTC day
	e.post()
	e.post()
	e.f.clk.Add(24*time.Hour - 20*time.Second - time.Second) // a second short of 24 hours after the first
	e.post()
	e.f.clk.Add(time.Second) // 24 hours after the first
	if e.f.clk.Now().Sub(first) != 24*time.Hour {
		t.Fatal("clock")
	}
	e.post()
	e.check([]bool{true, true, true, false, false, false, true}, 1)
}

// TestItemEventsCappedRows (T12-5): a by-item report over several pages
// holds one proven row per page for each member and version past the
// caps, the first such event of the page, and their counts sum to the
// events past the caps; a team admin sees m2's rows, m2 its own, and
// m1, an admin of the item's scope but not a team admin, none (an
// event's scope is "", as canReadAt reads it). The same rows after a restart.
func TestItemEventsCappedRows(t *testing.T) {
	defer func(n uint16, w uint64) { maxItemEvents, chainWindow = n, w }(maxItemEvents, chainWindow)
	maxItemEvents = 2
	e := newEventPoster(t, 72*time.Hour)
	for range 2 {
		e.post()
	}
	var over []uint64
	for range 12 {
		over = append(over, e.post())
	}
	want := []bool{true, true}
	for range over {
		want = append(want, false)
	}
	chainWindow = over[5] - over[0] // the over-cap events span three windows
	before := e.check(want, 3)
	if before.cappedAt[0] != over[0] {
		t.Fatalf("the first row is at %d, want the first event past the caps (%d)", before.cappedAt[0], over[0])
	}
	e.f.publishChain()
	own := e.f.chainRecordsOf(e.f.m2, chain.Filter{By: chain.ByItem, Item: dbItem})
	if own.capped[memberV{kid(e.f.m2), dbItem, 1}] != uint32(len(over)) {
		t.Fatalf("m2's own report: rows %v", own.capped)
	}
	if other := e.f.chainRecordsOf(e.f.m1, chain.Filter{By: chain.ByItem, Item: dbItem}); len(other.cappedAt) != 0 {
		t.Fatalf("m1's report holds m2's rows at %v", other.cappedAt)
	}
	e.f.reopen()
	after := e.check(want, 3)
	if !slices.Equal(after.cappedAt, before.cappedAt) {
		t.Fatalf("rows after a restart at %v, before at %v", after.cappedAt, before.cappedAt)
	}
}
