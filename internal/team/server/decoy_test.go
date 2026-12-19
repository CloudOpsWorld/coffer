package server

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/wire"
)

var (
	baitItem = [16]byte{0xba}
	realItem = [16]byte{0xbb}
)

// decoyFx is settingsFx with m3 an admin of eng only, published.
func decoyFx(t *testing.T) *fx {
	f := settingsFx(t)
	f.addMember(f.m3, "m3", "eng")
	f.scopeAdmin(f.m3, "eng", true)
	f.publish()
	return f
}

// mark has m1 and f1 (two admins of ops) sign the decoy setting of item
// at seq.
func (f *fx) mark(item [16]byte, seq uint64, decoy bool) {
	f.t.Helper()
	st := f.decoyAt(seq, "ops", item, decoy)
	f.wantResult(f.m1, st, false, 1)
	f.wantResult(f.f1, st, true, 2)
}

// listed is id's ListItems answer, by item.
func (f *fx) listed(id *identity.Identity) map[[16]byte]proto.ItemInfo {
	f.t.Helper()
	l, err := proto.UnmarshalItemList(f.ok(f.sess(id), proto.TypeListItems, proto.ListItems{}.Marshal()))
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[[16]byte]proto.ItemInfo{}
	for _, it := range l.Items {
		out[it.ItemID] = it
	}
	return out
}

// decoyAlerts is the decoy alerts in id's mailbox.
func (f *fx) decoyAlerts(id *identity.Identity) []proto.Alert {
	f.t.Helper()
	return f.ruleAlerts(id, proto.RuleDecoy)
}

// getVersion is id's GetVersion of item's current version.
func (f *fx) getVersion(id *identity.Identity, item [16]byte) ([]byte, *proto.Error) {
	f.t.Helper()
	resp, perr, _ := call(f.t, f.s, f.sess(id), proto.TypeGetVersion, proto.GetVersion{ItemID: item}.Marshal())
	return resp, perr
}

// TestDecoyMarkTwoAdmins: a decoy mark applies with two admins of ops,
// waits with one, and is refused from an admin of another scope.
func TestDecoyMarkTwoAdmins(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	st := f.decoyAt(1, "ops", baitItem, true)
	f.wantRefused(f.m3, st, proto.CodeNotAdmin)
	f.wantResult(f.m1, st, false, 1)
	if f.s.isDecoy(baitItem) {
		t.Fatal("marked with one signature")
	}
	if _, ok := f.listed(f.m2)[baitItem]; !ok {
		t.Fatal("hidden while the mark waits")
	}
	f.wantResult(f.f1, st, true, 2)
	if !f.s.isDecoy(baitItem) {
		t.Fatal("not marked with two")
	}
}

// TestDecoyHiddenFromLists (Review Focus 3): once marked, a member's
// ListItems leaves the decoy out, while a scope admin's and a team
// admin's list it with Decoy; an admin of another scope never sees it.
// After a restart the same holds (the index is rebuilt). Once unmarked,
// the member sees it again, and the flag is false.
func TestDecoyHiddenFromLists(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	f.putItem(realItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	check := func(when string) {
		t.Helper()
		if l := f.listed(f.m2); len(l) != 1 || l[realItem].Decoy {
			t.Fatalf("%s: member lists %+v", when, l)
		}
		for _, id := range []*identity.Identity{f.m1, f.f2} {
			l := f.listed(id)
			if len(l) != 2 || !l[baitItem].Decoy || l[realItem].Decoy {
				t.Fatalf("%s: admin %x lists %+v", when, kid(id), l)
			}
		}
		if l := f.listed(f.m3); len(l) != 0 {
			t.Fatalf("%s: eng's admin lists %+v", when, l)
		}
	}
	check("marked")
	f.reopen()
	f.publish()
	check("after a restart")
	f.mark(baitItem, 2, false)
	if l := f.listed(f.m2); len(l) != 2 || l[baitItem].Decoy {
		t.Fatalf("unmarked: member lists %+v", l)
	}
	if l := f.listed(f.m1); l[baitItem].Decoy {
		t.Fatalf("unmarked: admin lists %+v", l)
	}
}

// TestDecoyAlerts (F4, F24; the server's ops driven directly): a
// member's request, an admin's approval of it (the alert names the
// grantee), its release and a GetVersion each raise one decoy alert,
// sent with the next alert batch, to ops's admins and the team admins, none suppressed, a repeat
// fetch again; never to the member. An admin of ops fetching the version,
// or approving a grant to another admin, raises none.
func TestDecoyAlerts(t *testing.T) {
	f := decoyFx(t)
	ver := f.putItem(baitItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	n := 0
	want := func(what string) {
		t.Helper()
		n++
		for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
			l := f.decoyAlerts(id)
			if len(l) != n {
				t.Fatalf("after %s, admin %x holds %d decoy alerts, want %d", what, kid(id), len(l), n)
			}
			a := l[n-1]
			if a.Note != what || a.Subject != kid(f.m2) || a.Item != baitItem || a.Scope != "ops" || a.Suppressed != 0 {
				t.Fatalf("after %s: %+v", what, a)
			}
		}
		for _, id := range []*identity.Identity{f.m2, f.m3} {
			if l := f.alertsOf(id); len(l) != 0 {
				t.Fatalf("after %s, %x holds alerts %+v", what, kid(id), l)
			}
		}
	}
	rid := f.newRequest(f.m2, baitItem)
	want("request")
	app, envs, g := f.mkApprovalFor(ver, f.f1, f.m2, rid, f.clk.Now().Add(-time.Minute).Unix(), 0, items.RightsUse, time.Hour)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(app, envs))
	want("approval")
	if _, perr := f.fetchW(f.m2, g); perr != nil {
		t.Fatal(perr)
	}
	want("release")
	for range 2 {
		if _, perr := f.getVersion(f.m2, baitItem); perr != nil {
			t.Fatal(perr)
		}
		want("version fetch")
	}
	if _, perr := f.getVersion(f.m1, baitItem); perr != nil {
		t.Fatal(perr)
	}
	f.approve(ver, f.f1, f.m1, 0, items.RightsUse, time.Hour)
	if l := f.decoyAlerts(f.f2); len(l) != n {
		t.Fatalf("an admin's fetch or grant alerted: %+v", l[n:])
	}
}

// requesterView is what a member sees of a request flow for item: each
// response's type and code, and the mail kinds it received, in order.
type requesterView struct {
	codes []uint16
	mail  []uint8
}

// flowFor runs a member's flow against item (ver, admins ops's): m2's
// request, f1's approval of it, m2's release and version fetch, and
// m2's ListItems-independent views; it returns what m2 saw.
func (f *fx) flowFor(ver items.Built, rid [16]byte) requesterView {
	f.t.Helper()
	var v requesterView
	code := func(perr *proto.Error) uint16 {
		if perr != nil {
			return perr.Code
		}
		return 0
	}
	mailBefore := len(f.sync(f.m2, 0, 0).Mail)
	v.codes = append(v.codes, code(f.postRequest(f.m2, ver.Version.ItemID, rid)))
	v.codes = append(v.codes, code(f.postRequest(f.m2, ver.Version.ItemID, rid))) // a retry
	app, envs, g := f.mkApprovalFor(ver, f.f1, f.m2, rid, f.clk.Now().Add(-time.Minute).Unix(), 1, items.RightsUse, time.Hour)
	_, perr, _ := call(f.t, f.s, f.sess(f.f1), proto.TypePostApproval, postBody(app, envs))
	v.codes = append(v.codes, code(perr))
	_, perr = f.fetchW(f.m2, g)
	v.codes = append(v.codes, code(perr))
	_, perr = f.fetchW(f.m2, g) // one use: exhausted
	v.codes = append(v.codes, code(perr))
	_, perr = f.getVersion(f.m2, ver.Version.ItemID)
	v.codes = append(v.codes, code(perr))
	_, perr = f.getGrant(f.m2, g)
	v.codes = append(v.codes, code(perr))
	for _, m := range f.sync(f.m2, 0, 0).Mail[mailBefore:] {
		v.mail = append(v.mail, m.Kind)
	}
	return v
}

// recShape is a chain record's kind and encoded length: what the chain's
// growth tells a member that cannot read it.
type recShape struct {
	kind chain.Kind
	size int
}

// shapes is the shape of each record from index from on.
func (f *fx) shapes(from uint64) []recShape {
	f.t.Helper()
	var out []recShape
	for i := from; i < f.s.ChainLen(); i++ {
		b, err := f.s.st.ChainRecord(i)
		if err != nil {
			f.t.Fatal(err)
		}
		r, err := chain.Unmarshal(b)
		if err != nil {
			f.t.Fatal(err)
		}
		out = append(out, recShape{r.Kind, len(b)})
	}
	return out
}

// TestDecoyNoTipOff (Review Focus 3; P6-7, P6-13 as amended): the same
// flow against a decoy and a normal item gives the requester the same
// response codes, the same mail (never a MailAlert) and the same chain
// growth (records of the same kinds and sizes, no alert record), and the
// requester reads the version records of both (it requested and fetched
// them) and of neither of eng's. The decoy alerts reach ops's admins with
// the next batch.
func TestDecoyNoTipOff(t *testing.T) {
	f := decoyFx(t)
	ix := func(b []byte) uint64 {
		i, err := proto.UnmarshalIndex(b)
		if err != nil {
			t.Fatal(err)
		}
		return i.Index
	}
	bait := f.newVersion(baitItem, "ops", 1, items.TierStandard, []byte("bait"), f.f1)
	baitV := ix(f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(bait, nil)))
	real := f.newVersion(realItem, "ops", 1, items.TierStandard, []byte("real"), f.f1)
	realV := ix(f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(real, nil)))
	engV := ix(f.ok(f.sess(f.f1), proto.TypePutVersion, f.putReq(f.newVersion([16]byte{0xe9}, "eng", 1, items.TierStandard, []byte("x"), f.f1), nil)))
	f.mark(baitItem, 1, true)
	if got := f.chainRead(f.sess(f.m2), baitV, realV, engV); len(got) != 0 {
		t.Fatalf("before any fetch, the member reads %v", got)
	}
	from := f.s.ChainLen()
	got := f.flowFor(bait, [16]byte{0x51})
	mid := f.s.ChainLen()
	want := f.flowFor(real, [16]byte{0x52})
	if !slices.Equal(got.codes, want.codes) || !slices.Equal(got.mail, want.mail) {
		t.Fatalf("decoy %+v, normal %+v", got, want)
	}
	if gs, ws := f.shapes(from)[:mid-from], f.shapes(mid); !slices.Equal(gs, ws) {
		t.Fatalf("the decoy's flow grew the chain by %v, the normal item's by %v", gs, ws)
	}
	for _, r := range f.chainRecs(from) {
		if r.Kind == chain.KindAlert || r.Kind == chain.KindAlertBatch {
			t.Fatalf("an alert recorded during the flow: %+v", r)
		}
	}
	if slices.Contains(got.mail, proto.MailAlert) || len(f.alertsOf(f.m2)) != 0 {
		t.Fatal("the requester was mailed an alert")
	}
	if l := f.decoyAlerts(f.f1); len(l) == 0 {
		t.Fatal("no decoy alert sent with the batch")
	}
	if read := f.chainRead(f.sess(f.m2), baitV, realV, engV); !slices.Equal(read, []uint64{baitV, realV}) {
		t.Fatalf("after the flows, the member reads %v", read)
	}
	if got := f.chainRead(f.sess(f.m3), baitV, realV); len(got) != 0 {
		t.Fatalf("another scope's admin reads %v", got)
	}
}

// TestDecoyFetchLooksReal (P6-13 as amended): two members fetch the same
// version, one before the item is marked a decoy and one after: the two
// answers are the same bytes and each fetch grows the chain by one record
// of the same kind and size; the decoy's alert waits for the next batch,
// so the fetch itself writes nothing else.
func TestDecoyFetchLooksReal(t *testing.T) {
	f := settingsFx(t)
	f.addMember(f.m3, "m3", "ops")
	f.publish()
	f.putItem(baitItem, "ops", items.TierStandard)
	fetch := func(id *identity.Identity) ([]byte, []recShape) {
		t.Helper()
		n := f.s.ChainLen()
		resp, perr := f.getVersion(id, baitItem)
		if perr != nil {
			t.Fatal(perr)
		}
		return resp, f.shapes(n)
	}
	before, beforeGrowth := fetch(f.m2)
	f.mark(baitItem, 1, true)
	after, afterGrowth := fetch(f.m3)
	if !bytes.Equal(before, after) {
		t.Fatal("the decoy's answer differs from the same item's before the mark")
	}
	if len(beforeGrowth) != 1 || beforeGrowth[0].kind != chain.KindFetch || !slices.Equal(beforeGrowth, afterGrowth) {
		t.Fatalf("growth before the mark %v, after %v", beforeGrowth, afterGrowth)
	}
	f.s.mu.Lock()
	queued := len(f.s.decoyQueue)
	f.s.mu.Unlock()
	if queued != 1 {
		t.Fatalf("%d alerts waiting for the batch, want the decoy's", queued)
	}
	if l := f.decoyAlerts(f.f1); len(l) != 1 || l[0].Subject != kid(f.m3) {
		t.Fatalf("decoy alerts %+v", l)
	}
}

// TestDecoySettingsAdminsOnly (Review Focus 3): a member's TypeSettings
// for ops's decoys is empty, like an admin of another scope's; ops's
// admin reads the mark; the setting-changed alert reaches only ops's
// admins and the team admins.
func TestDecoySettingsAdminsOnly(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	for _, id := range []*identity.Identity{f.m2, f.m3} {
		if l := f.settingsOf(id, proto.SettingDecoy, "ops"); len(l) != 0 {
			t.Fatalf("%x reads %d decoy settings", kid(id), len(l))
		}
	}
	if l := f.settingsOf(f.m1, proto.SettingDecoy, "ops"); len(l) != 1 || l[0].Pending {
		t.Fatalf("ops's admin reads %+v", l)
	}
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		if l := f.ruleAlerts(id, proto.RuleSettingChanged); len(l) != 1 {
			t.Fatalf("admin %x: %+v", kid(id), l)
		}
	}
	for _, id := range []*identity.Identity{f.m2, f.m3} {
		if l := f.alertsOf(id); len(l) != 0 {
			t.Fatalf("%x was alerted: %+v", kid(id), l)
		}
	}
}

// TestDecoySettingsPaged (T6-5): a scope's decoy settings come in pages
// by item id, an item's applied and waiting entries on one page; each
// page ends at the page size between items, More set, and the next
// starts after its last item. Another scope's marks are not listed.
func TestDecoySettingsPaged(t *testing.T) {
	f := decoyFx(t)
	defer func(n int) { maxSettingPage = n }(maxSettingPage)
	maxSettingPage = 3
	var ids [][16]byte
	for i := range 4 {
		id := [16]byte{0xa0, byte(i)}
		f.putItem(id, "ops", items.TierStandard)
		f.mark(id, 1, true)
		ids = append(ids, id)
	}
	f.putItem([16]byte{0xe0}, "eng", items.TierStandard)
	st := proto.Setting{TeamID: testTeam, Kind: proto.SettingDecoy, Seq: 1, LogSize: f.size(), Scope: "eng", Item: [16]byte{0xe0}, Decoy: true}
	f.wantResult(f.m3, st, false, 1)
	f.wantResult(f.f1, st, true, 2)
	f.wantResult(f.m1, f.decoyAt(2, "ops", ids[1], false), false, 1) // waits
	page := func(after [16]byte) proto.SettingList {
		t.Helper()
		l, err := proto.UnmarshalSettingList(f.ok(f.sess(f.f2), proto.TypeSettings, proto.SettingsReq{Kind: proto.SettingDecoy, Scope: "ops", After: after}.Marshal()))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	item := func(e proto.SettingEntry) [16]byte {
		set, err := proto.UnmarshalSetting(e.Body)
		if err != nil {
			t.Fatal(err)
		}
		return set.Item
	}
	p1 := page([16]byte{})
	if len(p1.Entries) != 3 || !p1.More || item(p1.Entries[0]) != ids[0] || item(p1.Entries[1]) != ids[1] || !p1.Entries[2].Pending || item(p1.Entries[2]) != ids[1] {
		t.Fatalf("page 1: %d entries, more %v", len(p1.Entries), p1.More)
	}
	p2 := page(ids[1])
	if len(p2.Entries) != 2 || p2.More || item(p2.Entries[0]) != ids[2] || item(p2.Entries[1]) != ids[3] {
		t.Fatalf("page 2: %d entries, more %v", len(p2.Entries), p2.More)
	}
	maxSettingPage = 2 // ids[1]'s two entries end page 1 early
	if p := page(ids[0]); len(p.Entries) != 2 || !p.More || item(p.Entries[0]) != ids[1] {
		t.Fatalf("a page holding one item's two entries: %d, more %v", len(p.Entries), p.More)
	}
	if p := page([16]byte{}); len(p.Entries) != 1 || !p.More || !bytes.Equal(p.Entries[0].Body, p1.Entries[0].Body) {
		t.Fatalf("a page cut between items: %d, more %v", len(p.Entries), p.More)
	}
}

// TestDecoyFollowsScope (T6-5): the decoy index files a mark under its
// item's current scope, and re-files it when a version of another scope
// is stored (items cannot move today; the index does not rely on it).
func TestDecoyFollowsScope(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	f.s.mu.Lock()
	f.s.moveDecoy(baitItem, "eng")
	ops, eng := len(f.s.decoyIdx["ops"]), len(f.s.decoyIdx["eng"])
	scope := f.s.decoyScopeOf(baitItem)
	f.s.mu.Unlock()
	if ops != 0 || eng != 1 || scope != "eng" {
		t.Fatalf("after a move: ops %d, eng %d, scope %q", ops, eng, scope)
	}
	if l := f.settingsOf(f.m3, proto.SettingDecoy, "eng"); len(l) != 1 {
		t.Fatalf("the new scope's admin reads %d marks", len(l))
	}
	if l := f.settingsOf(f.m1, proto.SettingDecoy, "ops"); len(l) != 0 {
		t.Fatalf("the old scope's admin reads %d marks", len(l))
	}
}

// TestDecoyRefusedProbeAlerted (C2): a member probing an item id of its
// scope that its list leaves out, with a request bound to refuse (a group
// of another scope), gets the same error bytes for a decoy as for a
// normal item, and the decoy's probe raises one alert. A non-admin's
// out-of-turn version for either item gets the same error bytes, with no
// version number, and the decoy's is alerted as an edit; an admin of the
// scope is told the current version.
func TestDecoyRefusedProbeAlerted(t *testing.T) {
	f := decoyFx(t)
	f.addMember(f.m2, "m2", "eng")
	eng := [16]byte{0xe0, 0x01}
	f.groupCreate(eng, "eng", "engs")
	f.groupMembers(eng, []*identity.Identity{f.m2}, nil)
	f.publish()
	f.putItem(baitItem, "ops", items.TierStandard)
	f.putItem(realItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	probe := func(item [16]byte) []byte {
		t.Helper()
		s, _ := f.groupRequestSigned(f.m2, item, eng)
		_, perr, _ := call(t, f.s, f.sess(f.m2), proto.TypePostRequest, proto.Reasoned{Signed: s.Marshal()}.Marshal())
		if perr == nil || perr.Code != proto.CodeRefused {
			t.Fatalf("probe: %v", perr)
		}
		return perr.Marshal()
	}
	if b, r := probe(baitItem), probe(realItem); !bytes.Equal(b, r) {
		t.Fatalf("decoy %q, normal %q", b, r)
	}
	if l := f.decoyAlerts(f.f1); len(l) != 1 || l[0].Note != "request" || l[0].Subject != kid(f.m2) {
		t.Fatalf("decoy alerts after the probe %+v", l)
	}
	put := func(id *identity.Identity, item [16]byte) *proto.Error {
		t.Helper()
		_, perr, _ := call(t, f.s, f.sess(id), proto.TypePutVersion, f.putReq(f.newVersion(item, "ops", 5, items.TierStandard, []byte("x"), id), nil))
		if perr == nil || perr.Code != proto.CodeConflict {
			t.Fatalf("out-of-turn version: %v", perr)
		}
		return perr
	}
	b, r := put(f.m2, baitItem), put(f.m2, realItem)
	if !bytes.Equal(b.Marshal(), r.Marshal()) || strings.Contains(b.Msg, "1") {
		t.Fatalf("decoy %q, normal %q", b.Msg, r.Msg)
	}
	if other := put(f.m2, [16]byte{0x77}); !bytes.Equal(other.Marshal(), r.Marshal()) {
		t.Fatalf("no such item %q, an existing one %q", other.Msg, r.Msg)
	}
	if l := f.decoyAlerts(f.f1); len(l) != 2 || l[1].Note != "edit" {
		t.Fatalf("decoy alerts after the edit %+v", l)
	}
	if a := put(f.m1, realItem); a.Msg != "put version: the current version is 1" {
		t.Fatalf("an admin is told %q", a.Msg)
	}
}

// markByFounders has f1 and f2 sign the decoy setting of item in ops at
// seq, at a fresh head.
func (f *fx) markByFounders(item [16]byte, seq uint64, decoy bool) {
	f.t.Helper()
	f.publish()
	st := f.decoyAt(seq, "ops", item, decoy)
	f.wantResult(f.f1, st, false, 1)
	f.wantResult(f.f2, st, true, 2)
}

// TestDecoyGroupApprovalRefused (final review M4): an eligible admin's
// approval of a group grant of a decoy is refused as any approval that
// makes no valid grant is (CodeNoGrant, the decoy not named), recorded
// and stored nowhere, the requester told nothing; the same approval of a
// normal item, and once the mark is taken back, is taken. A signer who is
// no admin of the scope gets the same answer for both items.
func TestDecoyGroupApprovalRefused(t *testing.T) {
	f, _, gk := groupFx(t, 1, true)
	bait := f.putItem(baitItem, "ops", items.TierStandard)
	real := f.putItem(realItem, "ops", items.TierStandard)
	f.markByFounders(baitItem, 1, true)
	baitReq, realReq := f.postGroupRequest(f.m1, baitItem, oncall), f.postGroupRequest(f.m1, realItem, oncall)
	// m2, no admin, signs f1's approval as its own.
	forged := func(ver items.Built, rid [16]byte) []byte {
		t.Helper()
		sg, envs, _ := f.groupApproval(ver, f.f1, f.m1, rid, gk, 0)
		app, err := items.UnmarshalApproval(sg.Body)
		if err != nil {
			t.Fatal(err)
		}
		app.Approver = kid(f.m2)
		_, perr, _ := call(t, f.s, f.sess(f.m2), proto.TypePostApproval, postBody(wire.Sign(f.m2.Sign, sg.Domain, app.Marshal()), envs))
		if perr == nil {
			t.Fatal("a non-admin's approval was taken")
		}
		return perr.Marshal()
	}
	if b, r := forged(bait, baitReq), forged(real, realReq); !bytes.Equal(b, r) {
		t.Fatalf("a non-admin's approval: decoy %q, normal %q", b, r)
	}
	n, mail := f.s.ChainLen(), len(f.sync(f.m1, 0, 0).Mail)
	perr, id := f.postGroupApproval(bait, f.f1, f.m1, baitReq, gk, 0)
	f.wantCode(perr, proto.CodeNoGrant, "a group approval of a decoy")
	if perr.Msg != items.ErrNoGrant.Error() {
		t.Fatalf("refusal %q", perr.Msg)
	}
	if _, err := f.s.st.Grant(id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the refused approval was stored: %v", err)
	}
	if f.s.ChainLen() != n || len(f.sync(f.m1, 0, 0).Mail) != mail {
		t.Fatal("the refusal left a record, or mailed the requester")
	}
	if perr, _ := f.postGroupApproval(real, f.f1, f.m1, realReq, gk, 0); perr != nil {
		t.Fatalf("a normal item: %v", perr)
	}
	f.markByFounders(baitItem, 2, false)
	if perr, _ := f.postGroupApproval(bait, f.f1, f.m1, baitReq, gk, 0); perr != nil {
		t.Fatalf("once unmarked: %v", perr)
	}
}

// TestDecoyGroupGrantNotCompleted (final review M4): a group grant that
// holds its approvals but whose completion was cut short is not completed
// by a tick or a repeated approval once its item is a decoy.
func TestDecoyGroupGrantNotCompleted(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	rid := f.postGroupRequest(f.m1, gItem, oncall)
	sg, envs, id := f.groupApproval(ver, f.f1, f.m1, rid, gk, 0)
	storeFail = func(op string) bool { return op == "approval-stored" || op == "chain-grant" }
	defer func() { storeFail = nil }()
	f.refused(f.sess(f.f1), proto.TypePostApproval, postBody(sg, envs), proto.CodeInternal)
	f.markByFounders(gItem, 1, true)
	storeFail = nil
	f.s.Tick()
	f.refused(f.sess(f.f1), proto.TypePostApproval, postBody(sg, envs), proto.CodeNoGrant)
	if g, err := f.s.st.Grant(id); err != nil || g.Complete {
		t.Fatalf("the grant of a decoy: complete %v, %v", g.Complete, err)
	}
	f.markByFounders(gItem, 2, false)
	f.s.Tick()
	if g, err := f.s.st.Grant(id); err != nil || !g.Complete {
		t.Fatalf("once unmarked: complete %v, %v", g.Complete, err)
	}
}

// TestDecoyRepeatedApprovalFormerAdmin (F-6): an admin approves two
// pending group grants, loses the role, then one item is marked a decoy:
// its approvals posted again get the same refusal, code and text, for
// both items, the one of a caller who is no admin.
func TestDecoyRepeatedApprovalFormerAdmin(t *testing.T) {
	f, _, gk := groupFx(t, 2, true) // m3 an admin of ops
	f.scopeAdmin(f.m1, "ops", true) // so that the tier stays approvable without m3
	bait := f.putItem(baitItem, "ops", items.TierStandard)
	real := f.putItem(realItem, "ops", items.TierStandard)
	approve := func(ver items.Built, item [16]byte) []byte {
		t.Helper()
		rid := f.postGroupRequest(f.m2, item, oncall)
		sg, envs, _ := f.groupApproval(ver, f.m3, f.m2, rid, gk, 0)
		body := postBody(sg, envs)
		f.ok(f.sess(f.m3), proto.TypePostApproval, body)
		return body
	}
	b, r := approve(bait, baitItem), approve(real, realItem)
	f.scopeAdmin(f.m3, "ops", false)
	f.markByFounders(baitItem, 1, true)
	post := func(body []byte) *proto.Error {
		t.Helper()
		_, perr, _ := call(t, f.s, f.sess(f.m3), proto.TypePostApproval, body)
		if perr == nil || perr.Code != proto.CodeNotAdmin {
			t.Errorf("a former admin's approval posted again: %v, want code %d", perr, proto.CodeNotAdmin)
		}
		return perr
	}
	if d, n := post(b), post(r); d == nil || n == nil || d.Code != n.Code || d.Msg != n.Msg {
		t.Fatalf("decoy %v, normal %v", d, n)
	}
}
