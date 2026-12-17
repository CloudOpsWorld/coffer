package server

import (
	"crypto/rand"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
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
func (f *fx) seedHours(n int) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	day := f.clk.Now().UTC().Truncate(24 * time.Hour)
	var l []relRec
	for k := n; k >= 1; k-- {
		at := day.Add(-time.Duration(k) * 24 * time.Hour).Add(time.Duration(9+k%9) * time.Hour)
		l = append(l, relRec{Grant: [16]byte{byte(k)}, Item: [16]byte{0xee}, V: 1, Scope: "ops", Time: at.Unix()})
	}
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

// TestRefusalFloodBounded (Review Focus 2, F5, P6-12): 100 000 refusals
// from 5000 sources (20 each, N lowered to 10) keep the table at
// MaxRefusalSources. Each tick takes under 50 ms; each source alerted on
// has its own alert (the cooldown key holds Source); each team admin holds
// at most the held-alert cap (lowered to 16), and Dropped plus the held
// ones account for every alert raised. Every source over N is accounted
// for: raised, still due in the table, or counted in the first alert's
// note (the 904 the full table lost).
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
	// A tick signs and writes at most MaxRefusalAlertsPerTick alerts
	// whatever the flood: its time is that of a quiet tick plus theirs.
	// Under 50 ms (the median, so one slow disk write does not fail the
	// test); no tick may take long.
	const ticks = 24
	var took []time.Duration
	for range ticks {
		start := time.Now()
		f.s.tick(f.clk.Add(TickInterval))
		took = append(took, time.Since(start))
	}
	slices.Sort(took)
	if took[ticks/2] > 50*time.Millisecond || took[ticks-1] > 250*time.Millisecond {
		t.Fatalf("ticks took %v", took)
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
	srcs := map[string]bool{}
	for _, a := range raised {
		if srcs[a.Source] || a.Count != 20 || a.Scope != "" {
			t.Fatalf("alert %+v", a)
		}
		srcs[a.Source] = true
	}
	if want := fmt.Sprintf("%d more alerts of this rule were counted, not sent", lost); !strings.Contains(raised[0].Note, want) {
		t.Fatalf("first note %q, want %q", raised[0].Note, want)
	}
	if n := len(raised) + f.s.RefusalSources() + lost; n != sources {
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
		if !slices.ContainsFunc(l, func(a proto.Alert) bool { return a.Source == raised[len(raised)-1].Source }) {
			t.Fatal("the newest alert was evicted")
		}
	}
	if l := f.ruleAlerts(f.m1, proto.RuleRefusedConnections); len(l) != 0 {
		t.Fatalf("an admin of ops only got %d refusal alerts", len(l))
	}
}
