package server

import (
	"crypto/rand"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
)

var (
	dbItem    = [16]byte{0xdb}
	otherItem = [16]byte{0xd0}
)

// tighten applies a thresholds setting at seq 1: the defaults with edit,
// signed by both team admins.
func (f *fx) tighten(edit func(rs []proto.RuleSetting)) {
	f.t.Helper()
	f.wantResult(f.f1, rulesAt(1, edit), false, 1)
	f.wantResult(f.f2, rulesAt(1, edit), true, 2)
}

// ruleAlerts is the alerts of rule in id's mailbox.
func (f *fx) ruleAlerts(id *identity.Identity, rule uint8) []proto.Alert {
	f.t.Helper()
	var out []proto.Alert
	for _, a := range f.alertsOf(id) {
		if a.Rule == rule {
			out = append(out, a)
		}
	}
	return out
}

// denyBody is the TypeDeny body of d signed by id.
func denyBody(t testing.TB, id *identity.Identity, d items.Deny) []byte {
	t.Helper()
	s, err := items.NewDeny(id, d)
	if err != nil {
		t.Fatal(err)
	}
	return proto.Blob{Data: s.Marshal()}.Marshal()
}

// deny has id deny request rid of requester for item (of scope).
func (f *fx) deny(id, requester *identity.Identity, rid, item [16]byte, scope string) *proto.Error {
	f.t.Helper()
	d := items.Deny{TeamID: testTeam, RequestID: rid, ItemID: item, Scope: scope, Requester: kid(requester)}
	_, perr, _ := call(f.t, f.s, f.sess(id), proto.TypeDeny, denyBody(f.t, id, d))
	return perr
}

// newRequest has id post a fresh request for item and returns its id.
func (f *fx) newRequest(id *identity.Identity, item [16]byte) [16]byte {
	f.t.Helper()
	var rid [16]byte
	rand.Read(rid[:])
	if perr := f.postRequest(id, item, rid); perr != nil {
		f.t.Fatal(perr)
	}
	return rid
}

// denials is how many denials of requester the server counts.
func (f *fx) denials(requester *identity.Identity) int {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	return len(f.s.denials[kid(requester)])
}

// TestRequestBurst (rule 1): with N lowered to 3 by a rules setting (the
// window stays at its 1-hour default: a shorter one is a loosening, F1),
// 2 requests in 10 minutes raise nothing, and a third raises one
// request-burst alert to each admin of ops, naming the member, never to
// the member.
func TestRequestBurst(t *testing.T) {
	f := settingsFx(t)
	f.tighten(burst(3))
	f.putItem(dbItem, "ops", items.TierStandard)
	f.newRequest(f.m2, dbItem)
	f.clk.Add(5 * time.Minute)
	f.newRequest(f.m2, dbItem)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		if l := f.ruleAlerts(id, proto.RuleRequestBurst); len(l) != 0 {
			t.Fatalf("2 requests: %+v", l)
		}
	}
	f.clk.Add(4 * time.Minute)
	f.newRequest(f.m2, dbItem)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		l := f.ruleAlerts(id, proto.RuleRequestBurst)
		if len(l) != 1 || l[0].Subject != kid(f.m2) || l[0].Scope != "ops" || l[0].Count != 3 {
			t.Fatalf("3 requests in 10 minutes: %+v", l)
		}
	}
	if l := f.alertsOf(f.m2); len(l) != 0 {
		t.Fatalf("the subject was told: %+v", l)
	}
}

// TestAfterDenial (rule 4): two admins deny M's request for db; M's next
// request for db raises one after-denial alert naming M and db; a request
// for another item raises nothing.
func TestAfterDenial(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	f.putItem(otherItem, "ops", items.TierStandard)
	rid := f.newRequest(f.m2, dbItem)
	for _, admin := range []*identity.Identity{f.f1, f.m1} {
		if perr := f.deny(admin, f.m2, rid, dbItem, "ops"); perr != nil {
			t.Fatal(perr)
		}
	}
	if l := f.ruleAlerts(f.f2, proto.RuleAfterDenial); len(l) != 0 {
		t.Fatalf("an alert before the next request: %+v", l)
	}
	f.clk.Add(time.Minute)
	f.newRequest(f.m2, otherItem)
	if l := f.ruleAlerts(f.f2, proto.RuleAfterDenial); len(l) != 0 {
		t.Fatalf("a request for another item: %+v", l)
	}
	f.clk.Add(time.Minute)
	f.newRequest(f.m2, dbItem)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		l := f.ruleAlerts(id, proto.RuleAfterDenial)
		if len(l) != 1 || l[0].Subject != kid(f.m2) || l[0].Item != dbItem || l[0].Count != 2 || l[0].Scope != "ops" {
			t.Fatalf("after two denials: %+v", l)
		}
	}
	if l := f.alertsOf(f.m2); len(l) != 0 {
		t.Fatalf("the requester was told: %+v", l)
	}
}

// TestDenyChecks (P6-11): a deny by a member who is not an admin of the
// scope, for an unknown request, naming another requester or another
// item, naming a scope the item is not of, or signed by another key, is
// refused; nothing is counted or recorded. The request stays stored.
func TestDenyChecks(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	f.putItem(otherItem, "ops", items.TierStandard)
	rid := f.newRequest(f.m2, dbItem)
	from := f.s.ChainLen()
	f.wantCode(f.deny(f.m2, f.m2, rid, dbItem, "ops"), proto.CodeNotAdmin, "a member who is no admin")
	f.wantCode(f.deny(f.f1, f.m2, [16]byte{0x99}, dbItem, "ops"), proto.CodeNotFound, "an unknown request")
	f.wantCode(f.deny(f.f1, f.m1, rid, dbItem, "ops"), proto.CodeRefused, "another requester")
	f.wantCode(f.deny(f.f1, f.m2, rid, otherItem, "ops"), proto.CodeRefused, "another item")
	f.wantCode(f.deny(f.f1, f.m2, rid, dbItem, "eng"), proto.CodeRefused, "another scope")
	d := items.Deny{TeamID: testTeam, RequestID: rid, ItemID: dbItem, Scope: "ops", Requester: kid(f.m2)}
	_, perr, _ := call(t, f.s, f.sess(f.f2), proto.TypeDeny, denyBody(t, f.f1, d))
	f.wantCode(perr, proto.CodeRefused, "signed by another admin")
	if n := f.denials(f.m2); n != 0 {
		t.Fatalf("%d denials counted", n)
	}
	for _, r := range f.chainRecs(from) {
		if r.Kind == chain.KindDeny {
			t.Fatal("a refused deny was recorded")
		}
	}
	if _, _, err := f.s.st.Request(rid); err != nil {
		t.Fatalf("the request: %v", err)
	}
}

// TestDenialCountedOnce (P6-11): one admin's two denials of one request
// count once and are recorded once; a second admin's denial counts
// again. The request stays stored for the other admins, and the deny
// records are hidden from the requester.
func TestDenialCountedOnce(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	rid := f.newRequest(f.m2, dbItem)
	from := f.s.ChainLen()
	for range 2 {
		if perr := f.deny(f.f1, f.m2, rid, dbItem, "ops"); perr != nil {
			t.Fatal(perr)
		}
	}
	if n := f.denials(f.m2); n != 1 {
		t.Fatalf("one admin twice: %d", n)
	}
	if perr := f.deny(f.m1, f.m2, rid, dbItem, "ops"); perr != nil {
		t.Fatal(perr)
	}
	if n := f.denials(f.m2); n != 2 {
		t.Fatalf("a second admin: %d", n)
	}
	var recs []chain.Record
	for _, r := range f.chainRecs(from) {
		if r.Kind == chain.KindDeny {
			recs = append(recs, r)
		}
	}
	if len(recs) != 2 || recs[0].Actor != kid(f.f1) || recs[1].Actor != kid(f.m1) || recs[0].Subject != kid(f.m2) || recs[0].Item != dbItem {
		t.Fatalf("deny records %+v", recs)
	}
	if _, _, err := f.s.st.Request(rid); err != nil {
		t.Fatalf("the request after denials: %v", err)
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if f.s.canRead(kid(f.m2), recs[0]) || !f.s.canRead(kid(f.m1), recs[0]) {
		t.Fatal("a deny record is read by its requester, or not by an admin of its scope")
	}
}

// TestDenyHiddenFromAdminRequester (P6-11): a requester who is an admin
// of the item's scope reads no deny record of its own request, though it
// reads another member's.
func TestDenyHiddenFromAdminRequester(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	from := f.s.ChainLen()
	rid := f.newRequest(f.m1, dbItem)
	if perr := f.deny(f.f1, f.m1, rid, dbItem, "ops"); perr != nil {
		t.Fatal(perr)
	}
	other := f.newRequest(f.m2, dbItem)
	if perr := f.deny(f.f1, f.m2, other, dbItem, "ops"); perr != nil {
		t.Fatal(perr)
	}
	var own, its *chain.Record
	for _, r := range f.chainRecs(from) {
		if r.Kind == chain.KindDeny {
			switch r.Subject {
			case kid(f.m1):
				own = &r
			case kid(f.m2):
				its = &r
			}
		}
	}
	if own == nil || its == nil {
		t.Fatal("deny records missing")
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if f.s.canRead(kid(f.m1), *own) {
		t.Fatal("a scope admin reads the denial of its own request")
	}
	if !f.s.canRead(kid(f.m1), *its) {
		t.Fatal("a scope admin does not read another member's denial")
	}
}

// longGrant gives m2 a complete one-approval grant on ver, valid from
// notBefore for d from now, unlimited uses; it returns its id.
func (f *fx) longGrant(ver items.Built, notBefore int64, d time.Duration) [16]byte {
	f.t.Helper()
	rid := f.storeRequest(f.m2, ver.Version.ItemID)
	s, envs, id := f.mkApprovalFor(ver, f.f1, f.m2, rid, notBefore, 0, items.RightsUse, d)
	f.ok(f.sess(f.f1), proto.TypePostApproval, postBody(s, envs))
	return id
}

// release has m2 fetch W of grant g.
func (f *fx) release(g [16]byte) {
	f.t.Helper()
	if _, perr := f.fetchW(f.m2, g); perr != nil {
		f.t.Fatal(perr)
	}
}

// seedHours gives m2 n releases in the 30 days before now, each at an
// hour from 09 to 17 UTC.
func (f *fx) seedHours(n int) { f.seedAt(n, func(k int) int { return 9 + k%9 }) }

// seedAt gives m2 n releases in the 30 days before now, the k-th (n down
// to 1) at hour(k) UTC.
func (f *fx) seedAt(n int, hour func(k int) int) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	day := f.clk.Now().UTC().Truncate(24 * time.Hour)
	var l []relRec
	for k := n; k >= 1; k-- {
		at := day.Add(-time.Duration(k) * 24 * time.Hour).Add(time.Duration(hour(k)) * time.Hour)
		l = append(l, relRec{Grant: [16]byte{byte(k)}, Item: [16]byte{0xee}, V: 1, Scope: "ops", Time: at.Unix()})
	}
	slices.SortFunc(l, relCmp)
	f.s.rel[kid(f.m2)] = l
}

// atHour moves the clock forward to the next hh:00 UTC.
func (f *fx) atHour(hh int) {
	now := f.clk.Now().UTC()
	next := now.Truncate(24 * time.Hour).Add(time.Duration(hh) * time.Hour)
	for !next.After(now) {
		next = next.Add(24 * time.Hour)
	}
	f.clk.Add(next.Sub(now))
}

// TestOffHours (rule 2, P6-10): 30 releases at 09:00-17:00 UTC over 30
// days, then one at 03:00, raise off-hours; one at 10:00 raises nothing;
// with 19 releases of history nothing is raised.
func TestOffHours(t *testing.T) {
	for _, c := range []struct {
		name    string
		history int
		hour    int
		raised  bool
	}{{"30 then 03:00", 30, 3, true}, {"30 then 10:00", 30, 10, false}, {"19 then 03:00", 19, 3, false}} {
		t.Run(c.name, func(t *testing.T) {
			f := settingsFx(t)
			f.atHour(c.hour)
			ver := f.putItem(dbItem, "ops", items.TierStandard)
			g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), time.Hour)
			f.seedHours(c.history)
			f.release(g)
			l := f.ruleAlerts(f.f1, proto.RuleOffHours)
			if !c.raised {
				if len(l) != 0 {
					t.Fatalf("raised: %+v", l)
				}
				return
			}
			if len(l) != 1 || l[0].Subject != kid(f.m2) || l[0].Grant != g || l[0].Item != dbItem || l[0].Count != uint32(c.history) {
				t.Fatalf("alerts %+v", l)
			}
		})
	}
}

// TestOffHoursNeighbours (rule 2, P6-10): the hours on either side of a
// release count as near, 23 and 00 included: a release at 18:00 after a
// history at 09-17 (17 is near) raises nothing, nor one at 00:00 after a
// history at 23:00; one at 02:00 after that history raises.
func TestOffHoursNeighbours(t *testing.T) {
	for _, c := range []struct {
		name   string
		hist   func(k int) int
		hour   int
		raised bool
	}{
		{"09-17 then 18:00", func(k int) int { return 9 + k%9 }, 18, false},
		{"23 then 00:00", func(int) int { return 23 }, 0, false},
		{"00 then 23:00", func(int) int { return 0 }, 23, false},
		{"23 then 02:00", func(int) int { return 23 }, 2, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := settingsFx(t)
			f.atHour(c.hour)
			ver := f.putItem(dbItem, "ops", items.TierStandard)
			g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), time.Hour)
			f.seedAt(30, c.hist)
			f.release(g)
			if l := f.ruleAlerts(f.f1, proto.RuleOffHours); (len(l) == 1) != c.raised || len(l) > 1 {
				t.Fatalf("raised %v: %+v", c.raised, l)
			}
		})
	}
}

// TestOffHoursUsesServerTime (P6-10): an audit event whose claimed time
// is 03:00 changes nothing; only the server's release times count.
func TestOffHoursUsesServerTime(t *testing.T) {
	f := settingsFx(t)
	f.atHour(10)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), time.Hour)
	f.seedHours(30)
	claimed := f.clk.Now().UTC().Truncate(24 * time.Hour).Add(3 * time.Hour)
	ev := []byte(fmt.Sprintf(`{"kind":"team-get","time":%q}`, claimed.Format(time.RFC3339)))
	f.ok(f.sess(f.m2), proto.TypePostAudit, proto.Blob{Data: wire.Sign(f.m2.Sign, proto.DomainAudit, ev).Marshal()}.Marshal())
	f.release(g)
	if l := f.ruleAlerts(f.f1, proto.RuleOffHours); len(l) != 0 {
		t.Fatalf("raised on a claimed time: %+v", l)
	}
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	h := f.s.rel[kid(f.m2)]
	if len(h) != 31 || h[30].Time != f.clk.Now().Unix() {
		t.Fatalf("history %d, last %+v", len(h), h[len(h)-1])
	}
}

// TestLateUse (rule 3): 5 uses of a 10-hour grant, 4 of them in its last
// hour, raise late-use once; a sixth late use raises nothing new.
func TestLateUse(t *testing.T) {
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	start := f.clk.Now()
	g := f.longGrant(ver, start.Unix(), 10*time.Hour)
	f.clk.Add(time.Hour)
	f.release(g)
	f.clk.Add(8*time.Hour + 10*time.Minute) // 9h10m: in the last hour
	for range 4 {
		if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 0 {
			t.Fatalf("raised before 5 uses: %+v", l)
		}
		f.release(g)
		f.clk.Add(5 * time.Minute)
	}
	l := f.ruleAlerts(f.f1, proto.RuleLateUse)
	if len(l) != 1 || l[0].Grant != g || l[0].Subject != kid(f.m2) || l[0].Count != 5 {
		t.Fatalf("after 5 uses: %+v", l)
	}
	f.release(g)
	if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 1 {
		t.Fatalf("a sixth late use: %+v", l)
	}
}

// TestLateUseOnce (rule 3): late-use is raised once per grant, also after
// its cooldown: with a 10-day grant (its last 10 %: one day), 5 late uses
// raise it; a late use more than AlertCooldown later raises nothing; nor
// does one after a restart.
func TestLateUseOnce(t *testing.T) {
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g := f.longGrant(ver, f.clk.Now().Unix(), 10*24*time.Hour)
	f.clk.Add(9*24*time.Hour + time.Hour)
	for range 5 {
		f.release(g)
		f.clk.Add(time.Minute)
	}
	if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 1 {
		t.Fatalf("after 5 late uses: %+v", l)
	}
	f.clk.Add(AlertCooldown + time.Hour)
	f.release(g)
	if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 1 {
		t.Fatalf("a late use after the cooldown: %+v", l)
	}
	f.reopen()
	f.release(g)
	if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 1 {
		t.Fatalf("a late use after a restart: %+v", l)
	}
}

// TestLateUseGroupSplit (rule 3, P6-10): uses of one group grant are
// counted per grant: m1's 3 late uses and m2's 2, each below N (5),
// raise late-use on the fifth.
func TestLateUseGroupSplit(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.clk.Add(groupGrantLife - 5*time.Minute) // in the last 10 % of the window
	for i, m := range []*identity.Identity{f.m1, f.m2, f.m1, f.m2, f.m1} {
		if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 0 {
			t.Fatalf("raised after %d uses: %+v", i, l)
		}
		if _, perr := f.fetchW(m, id); perr != nil {
			t.Fatal(perr)
		}
	}
	l := f.ruleAlerts(f.f1, proto.RuleLateUse)
	if len(l) != 1 || l[0].Grant != id || l[0].Subject != kid(f.m1) || l[0].Count != 5 {
		t.Fatalf("after 5 uses split between two members: %+v", l)
	}
}

// TestLateUseReload (rule 3, P6-23): the per-grant count is rebuilt at
// load: 4 late uses, a restart, and a fifth raises late-use.
func TestLateUseReload(t *testing.T) {
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g := f.longGrant(ver, f.clk.Now().Unix(), 10*time.Hour)
	f.clk.Add(9*time.Hour + 10*time.Minute)
	for range 4 {
		f.release(g)
	}
	f.reopen()
	if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 0 {
		t.Fatalf("raised before 5 uses: %+v", l)
	}
	f.release(g)
	if l := f.ruleAlerts(f.f1, proto.RuleLateUse); len(l) != 1 || l[0].Count != 5 {
		t.Fatalf("the fifth use after a restart: %+v", l)
	}
}

// TestRequestBurstAdminsAway (rule 1, T7-2): at the default thresholds
// (N 20 in an hour), 20 requests while no admin takes any (their
// mailboxes fill: the last are refused CodeFull) raise request-burst.
func TestRequestBurstAdminsAway(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	full := 0
	for range 20 {
		var rid [16]byte
		rand.Read(rid[:])
		if perr := f.postRequest(f.m2, dbItem, rid); perr != nil {
			if perr.Code != proto.CodeFull {
				t.Fatal(perr)
			}
			full++
		}
		f.clk.Add(time.Minute)
	}
	if full == 0 {
		t.Fatal("no request was refused: the test does not test the capacity path")
	}
	l := f.ruleAlerts(f.f1, proto.RuleRequestBurst)
	if len(l) != 1 || l[0].Subject != kid(f.m2) || l[0].Count != 20 {
		t.Fatalf("20 requests, %d refused: %+v", full, l)
	}
}

// TestRequestCountedOnce (rule 1): a request posted twice counts once.
func TestRequestCountedOnce(t *testing.T) {
	f := settingsFx(t)
	f.tighten(burst(3))
	f.putItem(dbItem, "ops", items.TierStandard)
	rid := f.newRequest(f.m2, dbItem)
	if perr := f.postRequest(f.m2, dbItem, rid); perr != nil {
		t.Fatal(perr)
	}
	f.newRequest(f.m2, dbItem)
	if l := f.ruleAlerts(f.f1, proto.RuleRequestBurst); len(l) != 0 {
		t.Fatalf("a repeat counted: %+v", l)
	}
	f.newRequest(f.m2, dbItem)
	if l := f.ruleAlerts(f.f1, proto.RuleRequestBurst); len(l) != 1 || l[0].Count != 3 {
		t.Fatalf("a third request: %+v", l)
	}
}

// TestRequestIDReused (rules 1 and 4, N1): a member fills its held
// requests, so its next request (id R) is refused CodeFull; R posted
// again, other bytes, for an item with 2 denials of its requests, is a new
// request for rule 1 and raises after-denial (refused CodeFull again).
func TestRequestIDReused(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	f.putItem(otherItem, "ops", items.TierStandard)
	rid := f.newRequest(f.m2, dbItem)
	for _, admin := range []*identity.Identity{f.f1, f.m1} {
		if perr := f.deny(admin, f.m2, rid, dbItem, "ops"); perr != nil {
			t.Fatal(perr)
		}
	}
	for range MaxHeldRequests - 1 {
		f.newRequest(f.m2, otherItem)
	}
	var r [16]byte
	rand.Read(r[:])
	f.wantCode(f.postRequest(f.m2, otherItem, r), proto.CodeFull, "a request past the held quota")
	if l := f.ruleAlerts(f.f2, proto.RuleAfterDenial); len(l) != 0 {
		t.Fatalf("raised before the repeat: %+v", l)
	}
	f.wantCode(f.postRequest(f.m2, dbItem, r), proto.CodeFull, "id R again, for db")
	l := f.ruleAlerts(f.f2, proto.RuleAfterDenial)
	if len(l) != 1 || l[0].Item != dbItem || l[0].Subject != kid(f.m2) {
		t.Fatalf("after-denial on a reused id: %+v", l)
	}
	f.s.mu.Lock()
	n := len(f.s.reqTimes[kid(f.m2)])
	f.s.mu.Unlock()
	if n != MaxHeldRequests+2 {
		t.Fatalf("rule 1 counted %d requests, want %d", n, MaxHeldRequests+2)
	}
	// The same bytes once more, an hour on (the alert's cooldown over,
	// still in rule 1's Window): rule 1 does not count it again, rule 4
	// judges it and raises again.
	f.clk.Add(AlertCooldown)
	f.wantCode(f.postRequest(f.m2, dbItem, r), proto.CodeFull, "the same bytes again")
	if l := f.ruleAlerts(f.f2, proto.RuleAfterDenial); len(l) != 2 {
		t.Fatalf("after-denial on a repeat: %+v", l)
	}
	f.s.mu.Lock()
	n = len(f.s.reqTimes[kid(f.m2)])
	f.s.mu.Unlock()
	if n != MaxHeldRequests+2 {
		t.Fatalf("rule 1 counted a repeat: %d", n)
	}
	// The denied request itself posted again, byte for byte (a retry: it
	// is stored, and out of rule 1's Window), the cooldown over: its own
	// denials are left out, so it raises nothing. A new request for db
	// then raises: the cooldown did not hide the retry.
	f.clk.Add(AlertCooldown + time.Minute)
	f.wantCode(f.postRequest(f.m2, dbItem, rid), proto.CodeFull, "the denied request again")
	if l := f.ruleAlerts(f.f2, proto.RuleAfterDenial); len(l) != 2 {
		t.Fatalf("after-denial on a retry of the denied request: %+v", l)
	}
	rand.Read(r[:])
	f.wantCode(f.postRequest(f.m2, dbItem, r), proto.CodeFull, "a new request for db")
	if l := f.ruleAlerts(f.f2, proto.RuleAfterDenial); len(l) != 3 {
		t.Fatalf("after-denial on a new request: %+v", l)
	}
}

// TestRequestsAgeOut (rule 1): requests older than the Window are not
// counted: 2, then a third 61 minutes later, raise nothing (no tick runs
// between: noteRequest drops them itself).
func TestRequestsAgeOut(t *testing.T) {
	f := settingsFx(t)
	f.tighten(burst(3))
	f.putItem(dbItem, "ops", items.TierStandard)
	f.newRequest(f.m2, dbItem)
	f.newRequest(f.m2, dbItem)
	f.clk.Add(61 * time.Minute)
	f.newRequest(f.m2, dbItem)
	if l := f.ruleAlerts(f.f1, proto.RuleRequestBurst); len(l) != 0 {
		t.Fatalf("requests out of the window counted: %+v", l)
	}
}

// TestDenialsAgeOut (rule 4): denials older than the Window (7 days) are
// not counted (no tick runs between).
func TestDenialsAgeOut(t *testing.T) {
	f := settingsFx(t)
	f.putItem(dbItem, "ops", items.TierStandard)
	rid := f.newRequest(f.m2, dbItem)
	for _, admin := range []*identity.Identity{f.f1, f.m1} {
		if perr := f.deny(admin, f.m2, rid, dbItem, "ops"); perr != nil {
			t.Fatal(perr)
		}
	}
	f.clk.Add(7*24*time.Hour + time.Minute)
	f.newRequest(f.m2, dbItem)
	if l := f.ruleAlerts(f.f1, proto.RuleAfterDenial); len(l) != 0 {
		t.Fatalf("denials out of the window counted: %+v", l)
	}
}

// TestReleaseHistoryCapped: a member's history holds at most
// maxRelPerMember releases; a new one drops the oldest.
func TestReleaseHistoryCapped(t *testing.T) {
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), time.Hour)
	f.s.mu.Lock()
	l := make([]relRec, maxRelPerMember)
	for i := range l {
		l[i] = relRec{Grant: [16]byte{0xee}, V: 1, Scope: "ops", Time: f.clk.Now().Add(-time.Duration(maxRelPerMember-i) * time.Minute).Unix()}
	}
	second := l[1]
	f.s.rel[kid(f.m2)] = l
	f.s.mu.Unlock()
	f.release(g)
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	h := f.s.rel[kid(f.m2)]
	if len(h) != maxRelPerMember || h[0] != second || h[len(h)-1].Grant != g {
		t.Fatalf("%d releases, first %+v, last %+v", len(h), h[0], h[len(h)-1])
	}
}

// TestRotationData (N2, F9): the rotation data keeps one entry per
// (member, item, version) released, apart from the rules' capped history:
// 5000 releases of one item leave another item's single release in it,
// though they push it out of s.rel. It is rebuilt at load, and dropped
// after RotationWindow.
func TestRotationData(t *testing.T) {
	f := settingsFx(t)
	va := f.putItem(dbItem, "ops", items.TierStandard)
	vb := f.putItem(otherItem, "ops", items.TierStandard)
	ga := f.longGrant(va, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour)
	gb := f.longGrant(vb, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour)
	f.release(gb)
	f.clk.Add(time.Second)
	f.release(ga)
	g, err := f.s.st.Grant(ga)
	if err != nil {
		t.Fatal(err)
	}
	a, b := relKey{dbItem, va.Version.V}, relKey{otherItem, vb.Version.V}
	f.s.mu.Lock()
	now := f.clk.Now()
	for i := range 5000 {
		at := now.Add(time.Duration(i+1) * time.Second)
		f.s.noteRelease(kid(f.m2), g, va.Version.V, now.Add(-time.Hour), now.Add(4*time.Hour), at)
	}
	rel, rot := f.s.rel[kid(f.m2)], maps.Clone(f.s.rot[kid(f.m2)])
	f.s.mu.Unlock()
	if len(rel) != maxRelPerMember || slices.ContainsFunc(rel, func(r relRec) bool { return r.Item == otherItem }) {
		t.Fatalf("s.rel: %d releases, the other item's kept: %v", len(rel), slices.ContainsFunc(rel, func(r relRec) bool { return r.Item == otherItem }))
	}
	if len(rot) != 2 || rot[b].Time == 0 || rot[a].Time != now.Add(5000*time.Second).Unix() || rot[a].Scope != "ops" {
		t.Fatalf("rotation data %+v", rot)
	}
	f.reopen()
	f.s.mu.Lock()
	rot = maps.Clone(f.s.rot[kid(f.m2)])
	f.s.mu.Unlock()
	if len(rot) != 2 || rot[a].Time == 0 || rot[b].Time == 0 || rot[a].Scope != "ops" {
		t.Fatalf("rotation data after a restart %+v", rot)
	}
	f.clk.Add(RotationWindow + time.Hour)
	f.s.tick(f.clk.Now())
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	if len(f.s.rot) != 0 {
		t.Fatalf("rotation data after RotationWindow %+v", f.s.rot)
	}
}

// TestHistoryReload (P6-23): after a restart, s.rel equals the live one,
// and both drop what is older than RotationWindow.
func TestHistoryReload(t *testing.T) {
	f := settingsFx(t)
	ver := f.putItem(dbItem, "ops", items.TierStandard)
	g1 := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour)
	g2 := f.longGrant(ver, f.clk.Now().Add(-time.Minute).Unix(), 4*time.Hour)
	for i := range 5 {
		f.release(g1)
		if i%2 == 0 {
			f.release(g2) // the same second as g1's
		}
		f.clk.Add(10 * time.Minute)
	}
	snap := func() map[[32]byte][]relRec {
		f.s.mu.Lock()
		defer f.s.mu.Unlock()
		return maps.Clone(f.s.rel)
	}
	live := snap()
	if len(live[kid(f.m2)]) != 8 {
		t.Fatalf("live history %+v", live)
	}
	f.reopen()
	if got := snap(); !reflect.DeepEqual(got, live) {
		t.Fatalf("after a restart:\n%+v\nwant\n%+v", got, live)
	}
	f.clk.Add(RotationWindow)
	f.s.tick(f.clk.Now())
	if got := snap(); len(got) != 0 {
		t.Fatalf("live after RotationWindow: %+v", got)
	}
	f.reopen()
	if got := snap(); len(got) != 0 {
		t.Fatalf("reloaded after RotationWindow: %+v", got)
	}
}

// refuse counts n refusals from src (an address).
func (f *fx) refuse(src string, n int) {
	a := netip.MustParseAddr(src)
	if s := sourceText(refusalSource(a)); !slices.Contains(f.refSrcs, s) {
		f.refSrcs = append(f.refSrcs, s)
	}
	for range n {
		f.s.NoteRefusal(a, transport.RefuseKnock)
	}
}

// sourceTagRE is a recorded rule-5 Source (sourceTag, T12-8).
var sourceTagRE = regexp.MustCompile(`^hmac \d{4}-\d{2} [0-9a-f]{32}$`)

// tagOf is source's tag in the month of t (Unix seconds).
func (f *fx) tagOf(source string, t int64) string {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	return f.s.sourceTag(source, time.Unix(t, 0))
}

// refusalAlerts is the rule-5 alerts recorded from chain index from,
// each recorded Source, a tag (T12-8), replaced by the source refuse
// counted that it is the tag of in its alert's month (a tag of a source
// counted otherwise is kept).
func (f *fx) refusalAlerts(from uint64) []proto.Alert {
	f.t.Helper()
	var out []proto.Alert
	for _, a := range f.alertRecs(from) {
		if a.Rule != proto.RuleRefusedConnections {
			continue
		}
		if a.Source != "" && !sourceTagRE.MatchString(a.Source) {
			f.t.Fatalf("recorded source %q is not a tag", a.Source)
		}
		for _, s := range f.refSrcs {
			if a.Source != "" && f.tagOf(s, a.Time) == a.Source {
				a.Source = s
				break
			}
		}
		out = append(out, a)
	}
	return out
}

// toBucket moves the clock to d before the next multiple of the rule-5
// Window (10 minutes): a bucket boundary of the sliding window.
func (f *fx) toBucket(d time.Duration) {
	const w = 10 * time.Minute
	now := f.clk.Now()
	next := now.Truncate(w).Add(w)
	if next.Add(-d).Before(now) {
		next = next.Add(w)
	}
	f.clk.Add(next.Add(-d).Sub(now))
}

// TestRefusalSlidingWindow (rule 5, P6-12): N 10 within 10 minutes,
// sliding. 6 refusals a minute before a bucket boundary and 6 a minute
// after (12 within 2 minutes) raise one alert; so do 9 at 9:59 of a
// bucket and 9 at 19:58 (the next bucket's end: 18 within 10 minutes,
// N3). 6 and 6 more than a window apart, or 6 and 3 a minute apart,
// raise nothing.
func TestRefusalSlidingWindow(t *testing.T) {
	for _, c := range []struct {
		name   string
		before time.Duration // the first burst, before a boundary
		first  int
		gap    time.Duration
		second int
		raised bool
	}{
		{"across a boundary", time.Minute, 6, 2 * time.Minute, 6, true},
		{"bucket ends", time.Second, 9, 10*time.Minute - time.Second, 9, true},
		{"a window apart", time.Minute, 6, 12 * time.Minute, 6, false},
		{"under N", time.Minute, 6, 2 * time.Minute, 3, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := settingsFx(t)
			f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
			from := f.s.ChainLen()
			f.toBucket(c.before)
			f.refuse("192.0.2.7", c.first)
			f.clk.Add(c.gap)
			f.refuse("192.0.2.7", c.second)
			f.s.tick(f.clk.Now())
			l := f.refusalAlerts(from)
			if !c.raised {
				if len(l) != 0 {
					t.Fatalf("raised: %+v", l)
				}
				return
			}
			if len(l) != 1 || l[0].Source != "192.0.2.7" || l[0].Count < 10 {
				t.Fatalf("alerts %+v", l)
			}
		})
	}
}

// TestRefusalWindowChange (rule 5, N4): a new Window keeps the counting
// sources' counts: 6 refusals, the Window raised from 10 to 20 minutes,
// then 4 more raise the alert (N 10).
func TestRefusalWindowChange(t *testing.T) {
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
	from := f.s.ChainLen()
	f.toBucket(9 * time.Minute)
	f.refuse("192.0.2.7", 6)
	longer := func(rs []proto.RuleSetting) { rs[4].N, rs[4].Window = 10, 1200 }
	f.wantResult(f.f1, rulesAt(2, longer), false, 1)
	f.wantResult(f.f2, rulesAt(2, longer), true, 2)
	f.clk.Add(time.Minute)
	f.refuse("192.0.2.7", 4)
	f.s.tick(f.clk.Now())
	if l := f.refusalAlerts(from); len(l) != 1 || l[0].Source != "192.0.2.7" || l[0].Count != 10 {
		t.Fatalf("alerts %+v", l)
	}
}

// TestRefusalIPv6Prefix (rule 5): refusals from 10 addresses of one IPv6
// /64 count as one source, named by its /64; another /64 is another.
func TestRefusalIPv6Prefix(t *testing.T) {
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
	from := f.s.ChainLen()
	for i := range 10 {
		f.refuse(fmt.Sprintf("2001:db8:0:1::%x", i+1), 1)
	}
	f.refuse("2001:db8:0:2::1", 9)
	if n := f.s.RefusalSources(); n != 2 {
		t.Fatalf("%d sources", n)
	}
	f.s.tick(f.clk.Now())
	l := f.refusalAlerts(from)
	if len(l) != 1 || l[0].Source != "2001:db8:0:1::/64" || l[0].Count != 10 {
		t.Fatalf("alerts %+v", l)
	}
}

// TestRefusalPutBack (rule 5): a due source the tick puts back is merged
// with one counting again since (the counts summed), into one entry at
// the front of the due list, ahead of one due since.
func TestRefusalPutBack(t *testing.T) {
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
	f.refuse("192.0.2.1", 10)
	due, lost := f.s.takeRefusals()
	if len(due) != 1 || lost != 0 || f.s.RefusalSources() != 0 {
		t.Fatalf("took %+v, lost %d, %d left", due, lost, f.s.RefusalSources())
	}
	f.refuse("192.0.2.1", 3)
	f.refuse("192.0.2.2", 10)
	f.s.returnRefusals(due)
	if n := f.s.RefusalSources(); n != 2 {
		t.Fatalf("%d sources after the put-back", n)
	}
	again, _ := f.s.takeRefusals()
	want := []refDue{{src: netip.MustParseAddr("192.0.2.1"), count: 13}, {src: netip.MustParseAddr("192.0.2.2"), count: 10}}
	if !slices.Equal(again, want) {
		t.Fatalf("due after the put-back %+v, want %+v", again, want)
	}
}

// TestRefusalPutBackLost (rule 5): a source put back into a full table of
// due sources is lost, and summed in the next tick's aggregate alert.
func TestRefusalPutBackLost(t *testing.T) {
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
	f.s.refMu.Lock()
	f.s.ref.max = 2
	f.s.refMu.Unlock()
	from := f.s.ChainLen()
	f.refuse("192.0.2.1", 10)
	due, _ := f.s.takeRefusals()
	f.refuse("192.0.2.2", 10)
	f.refuse("192.0.2.3", 10)
	f.s.returnRefusals(due)
	f.s.refMu.Lock()
	_, held := f.s.ref.bySrc[netip.MustParseAddr("192.0.2.1")]
	n, lost := len(f.s.ref.bySrc), f.s.ref.lost
	f.s.refMu.Unlock()
	if held || n != 2 || lost != 1 {
		t.Fatalf("put back into a full table: held %v, %d sources, %d lost", held, n, lost)
	}
	f.s.maxRefusalAlerts = 3
	f.s.tick(f.clk.Now())
	l := f.refusalAlerts(from)
	if len(l) != 3 || l[0].Source != "" || l[0].Count != 1 || l[1].Source != "192.0.2.2" || l[2].Source != "192.0.2.3" {
		t.Fatalf("alerts %+v", l)
	}
}

// TestRefusalAggregate (rule 5, T7-5, T7-7): once the rule's key share is
// full, the sources with no key are summed into one alert: "N sources
// over threshold", at most one per AlertCooldown (its own cooldown), the
// sources summed meanwhile carried to the next one.
func TestRefusalAggregate(t *testing.T) {
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
	f.s.alertKeysPerRule = 2
	f.s.maxRefusalAlerts = 4
	from := f.s.ChainLen()
	for i := range 5 {
		f.refuse(fmt.Sprintf("192.0.2.%d", i+1), 10)
	}
	f.s.tick(f.clk.Now())
	l := f.refusalAlerts(from)
	if len(l) != 3 || l[0].Source != "192.0.2.1" || l[1].Source != "192.0.2.2" || l[2].Source != "" || l[2].Count != 3 ||
		!strings.HasPrefix(l[2].Note, "3 sources over threshold") {
		t.Fatalf("first tick: %+v", l)
	}
	from = f.s.ChainLen()
	for i := range 4 {
		f.refuse(fmt.Sprintf("198.51.100.%d", i+1), 10)
	}
	f.s.tick(f.clk.Add(TickInterval))
	if l := f.refusalAlerts(from); len(l) != 0 {
		t.Fatalf("second tick, within the aggregate's cooldown: %+v", l)
	}
	for i := range 2 {
		f.refuse(fmt.Sprintf("203.0.113.%d", i+1), 10)
	}
	f.s.tick(f.clk.Add(AlertCooldown - 2*TickInterval))
	if l := f.refusalAlerts(from); len(l) != 0 {
		t.Fatalf("just before the cooldown ends: %+v", l)
	}
	f.s.tick(f.clk.Add(TickInterval))
	l = f.refusalAlerts(from)
	if len(l) != 1 || l[0].Source != "" || l[0].Count != 6 || !strings.HasPrefix(l[0].Note, "6 sources over threshold") {
		t.Fatalf("once the cooldown is over, the count carried: %+v", l)
	}
	from = f.s.ChainLen()
	f.s.tick(f.clk.Add(AlertCooldown))
	if l := f.refusalAlerts(from); len(l) != 0 {
		t.Fatalf("a quiet tick: %+v", l)
	}
}

// TestRefusalBeforeGenesis (rule 5): before the team exists a source due
// is dropped, with a log line.
func TestRefusalBeforeGenesis(t *testing.T) {
	f := newFx(t)
	var mu sync.Mutex
	var logs []string
	f.logf = func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, fmt.Sprintf(format, a...))
	}
	f.reopen()
	f.refuse("192.0.2.7", 50) // the default N
	f.s.tick(f.clk.Now())
	if n := f.s.RefusalSources(); n != 0 {
		t.Fatalf("%d sources held", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "1 sources over the threshold before the team exists") }) {
		t.Fatalf("not logged: %q", logs)
	}
}

// TestRefusalConcurrentTick (rule 5; run with -race): NoteRefusal from
// several goroutines while ticks take, alert on and put back sources. The
// ticks start once every goroutine has refused at least 16·N times (a
// barrier: under load the goroutines may not have run at all), so each of
// its 8 hot sources is past N whatever the scheduling.
func TestRefusalConcurrentTick(t *testing.T) {
	const goroutines, n = 4, 10
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = n })
	f.s.refMu.Lock()
	f.s.ref.max = 64
	f.s.refMu.Unlock()
	var wg sync.WaitGroup
	var warm atomic.Int32 // goroutines past 16·n refusals
	stop := make(chan struct{})
	for g := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				if i == 16*n {
					warm.Add(1)
				}
				select {
				case <-stop:
					return
				default:
				}
				// 8 sources each refused often, and a new one now and
				// then (evicting the least recently refused).
				src := netip.AddrFrom4([4]byte{10, byte(g), 0, byte(i % 8)})
				if i%16 == 0 {
					src = netip.AddrFrom4([4]byte{10, byte(g), byte(i >> 16), byte(i >> 8)})
				}
				f.s.NoteRefusal(src, transport.RefuseTLS)
			}
		}()
	}
	for warm.Load() < goroutines {
		runtime.Gosched()
	}
	for range 20 {
		f.s.tick(f.clk.Add(TickInterval))
	}
	close(stop)
	wg.Wait()
	f.s.tick(f.clk.Add(TickInterval))
	if n := f.s.RefusalSources(); n > 64 {
		t.Fatalf("%d sources held", n)
	}
	if len(f.refusalAlerts(0)) == 0 {
		t.Fatal("no refusal alert")
	}
}

// TestRefusalFloodBounded (Review Focus 2, F5, P6-12): 100 000 refusals
// from 5000 sources (20 each, N lowered to 10) keep the table at
// MaxRefusalSources. The work under s.mu is bounded structurally
// (T8-11, refusalWorkHook): a tick walks at most MaxRefusalSources due
// sources, an O(1) cooldown check each, and raises at most
// MaxRefusalAlertsPerTick alerts, whatever the flood (one loose
// wall-clock sanity check stays on the walk); each source alerted on
// has its own alert (the cooldown key holds Source); each team admin holds
// at most the held-alert cap (lowered to 16), and Dropped plus the held
// ones account for every alert raised. Every source over N is accounted
// for: raised, still due in the table, or summed in the first tick's
// aggregate alert (the 904 the full table lost).
func TestRefusalFloodBounded(t *testing.T) {
	f := settingsFx(t)
	f.tighten(func(rs []proto.RuleSetting) { rs[4].N = 10 })
	const held = 16
	f.s.maxHeldAlerts = held
	from := f.s.ChainLen()
	const sources = 5000
	for i := range sources {
		src := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		for range 20 {
			f.s.NoteRefusal(src, transport.RefuseKnock)
		}
		if n := f.s.RefusalSources(); n > MaxRefusalSources {
			t.Fatalf("%d sources held", n)
		}
	}
	lost := sources - MaxRefusalSources
	type work struct{ walked, raised int }
	var works []work
	refusalWorkHook = func(walked, raised int) { works = append(works, work{walked, raised}) }
	t.Cleanup(func() { refusalWorkHook = nil })
	// The first flush walks all 4096 due sources under s.mu, one O(1)
	// cooldown check each, with no alert budget (no signature, no write).
	// The sources go back.
	due, lostN := f.s.takeRefusals()
	f.s.mu.Lock()
	f.s.maxRefusalAlerts = 0
	start := time.Now()
	left := f.s.flushRefusals(f.clk.Now(), due, lostN)
	walk := time.Since(start)
	f.s.maxRefusalAlerts = MaxRefusalAlertsPerTick
	f.s.mu.Unlock()
	f.s.returnRefusals(left)
	// The one wall-clock check, loose (a sanity bound: about 1 ms alone,
	// 2 s leaves room for any CPU contention).
	if len(left) != MaxRefusalSources || int(lostN) != lost || walk > 2*time.Second {
		t.Fatalf("the walk of %d due sources (%d lost) took %v; %d returned", len(due), lostN, walk, len(left))
	}
	if len(works) != 1 || works[0] != (work{MaxRefusalSources, 0}) {
		t.Fatalf("the walk's work: %+v", works)
	}
	// A tick walks at most the table and signs and writes at most
	// MaxRefusalAlertsPerTick alerts, whatever the flood.
	const ticks = 24
	works = nil
	for range ticks {
		f.s.tick(f.clk.Add(TickInterval))
	}
	if len(works) != ticks {
		t.Fatalf("%d flushes in %d ticks", len(works), ticks)
	}
	for i, w := range works {
		if w.walked > MaxRefusalSources || w.raised != MaxRefusalAlertsPerTick {
			t.Fatalf("tick %d: walked %d, raised %d (bounds %d, %d)", i, w.walked, w.raised, MaxRefusalSources, MaxRefusalAlertsPerTick)
		}
	}
	var raised []proto.Alert
	for _, a := range f.alertRecs(from) {
		if a.Rule == proto.RuleRefusedConnections {
			raised = append(raised, a)
		}
	}
	if len(raised) != ticks*MaxRefusalAlertsPerTick {
		t.Fatalf("%d alerts raised in %d ticks", len(raised), ticks)
	}
	sum := raised[0]
	if want := fmt.Sprintf("%d sources over threshold", lost); sum.Source != "" || sum.Count != uint32(lost) || !strings.HasPrefix(sum.Note, want) {
		t.Fatalf("first alert %+v, want the aggregate %q", sum, want)
	}
	srcs := map[string]bool{}
	for _, a := range raised[1:] {
		if a.Source == "" || srcs[a.Source] || a.Count != 20 || a.Scope != "" {
			t.Fatalf("alert %+v", a)
		}
		srcs[a.Source] = true
	}
	if n := len(raised) - 1 + f.s.RefusalSources() + lost; n != sources {
		t.Fatalf("accounted for %d of %d sources", n, sources)
	}
	// Only refusal alerts are evicted (the rule with the most waiting):
	// the held ones and Dropped account for every one raised.
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		l := f.ruleAlerts(id, proto.RuleRefusedConnections)
		if n := len(f.alertsOf(id)); n > held || len(l) == 0 {
			t.Fatalf("%d alerts held (%d refusal alerts), cap %d", n, len(l), held)
		}
		if d := int(l[len(l)-1].Dropped); len(l)+d != len(raised) {
			t.Fatalf("%d held + %d dropped, %d raised", len(l), d, len(raised))
		}
		if !slices.ContainsFunc(l, func(a proto.Alert) bool { return f.tagOf(a.Source, a.Time) == raised[len(raised)-1].Source }) {
			t.Fatal("the newest alert was evicted")
		}
	}
	if l := f.ruleAlerts(f.m1, proto.RuleRefusedConnections); len(l) != 0 {
		t.Fatalf("an admin of ops only got %d refusal alerts", len(l))
	}
}
