package client

// Tests that play a member re-wrapping wrong shares (T8-3), with
// items.SealRewrap.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/server"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// forgeRewraps makes the next key jobs of this test send re-wraps with
// every binding right but a garbage share (a member sending bad data).
func forgeRewraps(t *testing.T) {
	t.Helper()
	newRewraps = func(ver items.Version, g items.Grant, from *groupkey.Private, fromRewraps []items.Rewrap, to groupkey.Key, me *identity.Identity) ([]wire.Signed, error) {
		var out []wire.Signed
		for _, app := range g.Approvals {
			share := make([]byte, 33)
			if _, err := io.ReadFull(rand.Reader, share); err != nil {
				return nil, err
			}
			share[0] = 1 // a non-zero x
			s, err := items.SealRewrap(ver, g, app.Approver, to, share, me)
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		return out, nil
	}
	t.Cleanup(func() { newRewraps = items.NewRewraps })
}

// badWrapAlerts is the bad-wrap alerts an admin gets once the next alert
// batch is mailed (the clock moved past it).
func (tm *team) badWrapAlerts(admin string) []Alert {
	tm.t.Helper()
	tm.f.Advance(server.AlertBatchInterval)
	var out []Alert
	for _, a := range tm.sync(admin).Alerts {
		if a.Rule == proto.RuleBadWrap {
			out = append(out, a)
		}
	}
	return out
}

// short is the short id an alert note names a member by.
func (tm *team) short(name string) string { k := tm.kid(name); return fmt.Sprintf("%x", k[:4]) }

// TestForgedRewrapReported (T8-3, P6-15): m1 re-wraps a limited grant
// with garbage shares at rekey 1 and leaves. m2's use through them is
// refused before W is fetched, as corrupt shares naming m1 as re-wrapper
// and as the key's generator. m2's key job refuses to re-wrap that grant
// onward (the shares do not match the version's commitment) and uploads
// nothing, no key, no wrap and no re-wrap (review C1), so the junk never
// reaches rekey 2; the refusal is audited naming m1, and one report is
// sent (another job sends none). The admins it does not name get one
// bad-wrap alert, about m2 the reporter, naming m1 and blaming no one;
// alice, the grant's approver and the version's author, is named and
// gets none (review I1).
func TestForgedRewrapReported(t *testing.T) {
	tm, item, id := rekeyChain(t, 5, forgeRewraps, false)
	tm.sync("m2")
	tp := tm.tap("m2")
	_, err := tm.cl["m2"].Use(ctx(t), item)
	if !errors.Is(err, ErrSharesCorrupt) || !strings.Contains(err.Error(), `re-wrapped to the group key at rekey 1 by "m1" (the key made by "m1")`) {
		t.Fatalf("use of forged re-wraps: %v", err)
	}
	r := tm.groupJobs("m2")
	if len(r.Keys) != 0 || len(r.Wraps) != 0 {
		t.Fatalf("m2's re-key over a bad grant: %+v", r)
	}
	for _, typ := range []uint16{proto.TypePutGroupKey, proto.TypePutGroupWraps, proto.TypePutRewraps, proto.TypeFetchW} {
		if n := tp.count(typ); n != 0 {
			t.Fatalf("%d frames of type %d", n, typ)
		}
	}
	if n := tp.count(proto.TypeReportBad); n != 1 {
		t.Fatalf("%d reports sent", n)
	}
	found := false
	for _, d := range tm.auditDetails("team-group-key", "refused") {
		if strings.Contains(d, fmt.Sprintf("the shares of grant %x re-wrapped to the group key at rekey 1 by \"m1\" (the key made by \"m1\") do not open the version", id[:8])) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no refusal naming m1: %v", tm.auditDetails("team-group-key", "refused"))
	}
	tm.groupJobs("m2")
	if n := tp.count(proto.TypeReportBad); n != 1 {
		t.Fatalf("%d reports sent after a second job", n)
	}
	as := tm.badWrapAlerts("bob")
	if len(as) != 1 || as[0].Subject != tm.kid("m2") || as[0].Grant != id || as[0].Item != item ||
		!strings.Contains(as[0].Note, "reported by "+tm.short("m2")) || !strings.Contains(as[0].Note, tm.short("m1")) ||
		!strings.Contains(as[0].Note, tm.short("alice")) || !strings.HasSuffix(as[0].Note, "blame not established") {
		t.Fatalf("bob's bad-wrap alerts: %+v", as)
	}
	if as := tm.badWrapAlerts("alice"); len(as) != 0 {
		t.Fatalf("alice, named in the report, got its alert: %+v", as)
	}
}

// TestForgedRewrapFallsBack (review C1): the junk re-wraps of
// TestForgedRewrapReported, with two holders of the key at rekey 1 (m2
// and m4). Each one's key job meets the bad grant and uploads nothing, so
// no attempt restarts the fallback's wait (I-1): an hour after the first
// offer the key job falls back to a fresh key, which m2 makes and which
// completes at rekey 2 with no re-wrap, and the bad grant is revoked (m2,
// its requester, is told).
func TestForgedRewrapFallsBack(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.admit("m4", "ops")
	tm.groupChange(true, []string{"m4"}, nil)
	tm.groupJobs("m1")
	tm.sync("m2")
	rid, err := tm.cl["m2"].Request(ctx(t), item, testGroup, 4*time.Hour, "on call") // outlives the wait
	if err != nil {
		t.Fatal(err)
	}
	app, err := tm.cl["alice"].Approve(ctx(t), tm.prepare("alice", rid), 4*time.Hour, 5, items.RightsUse, "ok")
	if err != nil {
		t.Fatal(err)
	}
	id := app.GrantID
	tm.groupChange(true, nil, []string{"m3"})
	forgeRewraps(t)
	if r := tm.groupJobs("m1"); len(r.Keys) != 1 || r.Keys[0].Rekey != 1 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m1's re-key: %+v", r)
	}
	newRewraps = items.NewRewraps
	tm.groupChange(true, nil, []string{"m1"})
	tp2, tp4 := tm.tap("m2"), tm.tap("m4")
	for range 2 { // the holders take turns, as T7-4 has them
		for _, m := range []string{"m2", "m4"} {
			if r := tm.groupJobs(m); len(r.Keys) != 0 {
				t.Fatalf("%s's key job over a bad grant: %+v", m, r)
			}
		}
		tm.f.Advance(server.GroupKeyLife / 2)
	}
	if n := tp2.count(proto.TypePutGroupKey) + tp4.count(proto.TypePutGroupKey); n != 0 {
		t.Fatalf("%d keys uploaded over a bad grant", n)
	}
	// Each holder met the bad grant (not just went unoffered): each sent
	// its own report, once.
	if n2, n4 := tp2.count(proto.TypeReportBad), tp4.count(proto.TypeReportBad); n2 != 1 || n4 != 1 {
		t.Fatalf("reports sent: m2 %d, m4 %d", n2, n4)
	}
	r := tm.groupJobs("m2")
	if len(r.Keys) != 1 || r.Keys[0].Rekey != 2 || r.Keys[0].Rewrapped != 0 {
		t.Fatalf("m2's key job after the fallback: %+v", r)
	}
	if res := tm.sync("m2"); !has(res.Removed, id) {
		t.Fatalf("the bad grant was not revoked: %+v", res.Removed)
	}
	if !anyContains(tm.auditDetails("team-group-key", "refused"), "nothing is uploaded at this re-key count") {
		t.Fatalf("no refusal audited: %v", tm.auditDetails("team-group-key", "refused"))
	}
}

// TestForgedRewrapCachedRefused (T8-3, P6-15): m2 used an unlimited grant
// (its W cached); m1 re-wraps it with garbage shares at rekey 1 and
// leaves. m2's key job refuses to re-wrap it onward just the same (the
// commitment needs no W), and stores no key (review C1): no W fetched, no
// key, wrap or re-wrap sent, audited naming m1 as re-wrapper and
// generator.
func TestForgedRewrapCachedRefused(t *testing.T) {
	tm, _, id := rekeyChain(t, 0, forgeRewraps, true)
	tm.sync("m2")
	if !tm.cl["m2"].cfg.Cache.Cached(id) {
		t.Fatal("m2 holds no cached parts")
	}
	tp := tm.tap("m2")
	r, err := tm.cl["m2"].GroupJobs(ctx(t))
	if err != nil || len(r.Keys) != 0 || len(r.Wraps) != 0 {
		t.Fatalf("m2's key job over forged re-wraps: %+v %v", r, err)
	}
	for _, typ := range []uint16{proto.TypeFetchW, proto.TypePutGroupKey, proto.TypePutGroupWraps, proto.TypePutRewraps} {
		if n := tp.count(typ); n != 0 {
			t.Fatalf("%d frames of type %d", n, typ)
		}
	}
	found := false
	for _, d := range tm.auditDetails("team-group-key", "refused") {
		if strings.Contains(d, `re-wrapped to the group key at rekey 1 by "m1" (the key made by "m1") do not open the version`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no refusal naming m1: %v", tm.auditDetails("team-group-key", "refused"))
	}
}

// TestForgedRewrapUnverified (Minor 3, amended by final review I-2): m1
// forges re-wraps at rekey 1 and then leaves the team: its signatures are
// still checked, against the key history, so the use error names m1 as
// re-wrapper and generator without an "(unverified)" mark (the bytes are
// proven m1's).
func TestForgedRewrapUnverified(t *testing.T) {
	tm, item, _ := rekeyChain(t, 5, forgeRewraps, false)
	delete(tm.cl, "m1")
	tm.govern("alice", "bob", teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: tm.kid("m1"), Scope: "ops"}.Marshal()
	})
	tm.sync("m2")
	_, err := tm.cl["m2"].Use(ctx(t), item)
	if !errors.Is(err, ErrSharesCorrupt) ||
		!strings.Contains(err.Error(), `re-wrapped to the group key at rekey 1 by "m1" (the key made by "m1")`) || strings.Contains(err.Error(), "unverified") {
		t.Fatalf("use of forged re-wraps by a member who left the team: %v", err)
	}
}

// TestJunkWrapReported (P6-15): m1 wraps a wrong seed (validly sealed,
// signed by m1) to m3, a newcomer of the group. m3's use is refused
// before W is fetched, naming m1, and one BadWrap report is sent for
// (group, rekey 0), not one per use; the scope's admins get one bad-wrap
// alert about m3, the reporter, naming m1.
func TestJunkWrapReported(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	tm.groupGrant("m2", item, 5)
	m3 := tm.kid("m3")
	newWrap = func(p *groupkey.Private, me *identity.Identity, member identity.Public) (wire.Signed, error) {
		if wire.KeyID(member.Sign) != m3 {
			return groupkey.NewWrap(p, me, member)
		}
		seed := make([]byte, xwing.SeedSize)
		if _, err := io.ReadFull(rand.Reader, seed); err != nil {
			return wire.Signed{}, err
		}
		return groupkey.SealWrap(p.Key(), seed, me, member)
	}
	t.Cleanup(func() { newWrap = groupkey.NewWrap })
	tm.groupChange(true, []string{"m3"}, nil)
	if r := tm.groupJobs("m1"); len(r.Wraps) != 1 || r.Wraps[0].Wrapped != 1 {
		t.Fatalf("m1's wrap job: %+v", r)
	}
	newWrap = groupkey.NewWrap
	tm.sync("m3")
	tp := tm.tap("m3")
	for range 2 {
		_, err := tm.cl["m3"].Use(ctx(t), item)
		if !errors.Is(err, groupkey.ErrKeyMismatch) || !strings.Contains(err.Error(), `it was made by "m1", the key by "m1"`) {
			t.Fatalf("use with a junk wrap: %v", err)
		}
	}
	if n, f := tp.count(proto.TypeReportBad), tp.count(proto.TypeFetchW); n != 1 || f != 0 {
		t.Fatalf("%d reports, %d W fetches", n, f)
	}
	as := tm.badWrapAlerts("alice")
	if len(as) != 1 || as[0].Subject != m3 || as[0].Group != testGroup || as[0].Grant != ([16]byte{}) ||
		as[0].Note != fmt.Sprintf("reported by %s; signers %s; blame not established", tm.short("m3"), tm.short("m1")) {
		t.Fatalf("alice's bad-wrap alerts: %+v", as)
	}
}

// corruptGrant is TestUseCorruptNamesSenders' setup: carol holds a
// personal grant (one use) of an epoch whose shares alice corrupted.
func corruptGrant(t *testing.T) (*team, [16]byte) {
	tm := newOps(t, teamlog.TierStandard, 2)
	id := tm.put(items.TierStandard, "x")
	tm.makeAdmin("erin", "ops")
	bad := tm.kid("alice")
	newSubShares = func(ver items.Version, from items.ShareDef, rec items.ShareRecord, to items.ShareDef, me *identity.Identity,
		recipients map[[32]byte]identity.Public) ([]wire.Signed, error) {
		if wire.KeyID(me.Public().Sign) != bad {
			return items.NewSubShares(ver, from, rec, to, me, recipients)
		}
		out := make([]wire.Signed, len(to.Holders))
		for i := range to.Holders {
			subs, err := items.NewSubShares(ver, from, rec, to, me, recipients)
			if err != nil {
				return nil, err
			}
			out[i] = subs[i]
		}
		return out, nil
	}
	t.Cleanup(func() { newSubShares = items.NewSubShares })
	tm.reshareAll("alice", "bob", "dave", "erin")
	rid := tm.ask("carol", id, time.Hour)
	tm.approve("erin", tm.prepare("erin", rid), 1)
	tm.approve("bob", tm.prepare("bob", rid), 1)
	if r := tm.sync("carol"); len(r.Granted) != 1 {
		t.Fatal("no grant")
	}
	return tm, id
}

// TestUseCorruptBeforeFetch (P6-15): a personal grant whose shares do not
// combine to the version's a_v fails at use with ErrSharesCorrupt before
// FetchW is sent, so the server counts no use (it counts one only at
// FetchW) and the grant stays cached; a second try fails the same way.
func TestUseCorruptBeforeFetch(t *testing.T) {
	tm, item := corruptGrant(t)
	tp := tm.tap("carol")
	for range 2 {
		if _, err := tm.cl["carol"].Use(ctx(t), item); !errors.Is(err, ErrSharesCorrupt) {
			t.Fatalf("use of corrupt shares: %v", err)
		}
	}
	if n := tp.count(proto.TypeFetchW); n != 0 {
		t.Fatalf("W fetched %d times: a use spent on corrupt shares", n)
	}
	if !slices.ContainsFunc(tm.cl["carol"].cfg.Cache.List(), func(g Grant) bool { return g.ItemID == item }) {
		t.Fatal("the grant left the cache")
	}
}

// TestUseWipesBeforeFetch (F17): a use rebuilds a_v and wipes it before
// FetchW is sent (wipe before I/O), for a personal grant as for a group
// one, then rebuilds it after W arrives, and opens the item.
func TestUseWipesBeforeFetch(t *testing.T) {
	check := func(t *testing.T, tm *team, member string, item [16]byte, want string) {
		tp := tm.tap(member)
		var mu sync.Mutex
		var before int // wipes of 32 bytes while no FetchW was sent
		wipeSeed = func(b []byte) {
			if len(b) == 32 && tp.count(proto.TypeFetchW) == 0 {
				mu.Lock()
				before++
				mu.Unlock()
			}
			secmem.Wipe(b)
		}
		t.Cleanup(func() { wipeSeed = secmem.Wipe })
		tm.use(member, item, want)
		mu.Lock()
		defer mu.Unlock()
		if before == 0 || tp.count(proto.TypeFetchW) != 1 {
			t.Fatalf("%d wipes before the W fetch, %d fetches", before, tp.count(proto.TypeFetchW))
		}
	}
	t.Run("personal", func(t *testing.T) {
		tm := newOps(t, teamlog.TierStandard, 1)
		item := tm.put(items.TierStandard, "s3cret")
		rid := tm.ask("carol", item, time.Hour)
		tm.approve("dave", tm.prepare("dave", rid), 1)
		tm.sync("carol")
		check(t, tm, "carol", item, "s3cret")
	})
	// The group path also wipes the group key's seed (32 bytes) before
	// the fetch, so the count above would pass without a_v wiped (review
	// I3): the exact slice GroupGrantKey returned before the fetch must be
	// the one wiped then, and zero.
	t.Run("group", func(t *testing.T) {
		tm, item := groupTeam(t, "m1", "m2")
		tm.groupJobs("m1")
		tm.groupGrant("m2", item, 1)
		tm.sync("m2")
		tp := tm.tap("m2")
		var mu sync.Mutex
		var pre [][]byte // a_v as GroupGrantKey returned it before the fetch
		wiped := map[*byte]bool{}
		groupGrantKeyOf = func(ver items.Version, g items.Grant, gp *groupkey.Private, rws []items.Rewrap) ([]byte, error) {
			a, err := items.GroupGrantKey(ver, g, gp, rws)
			if err == nil && tp.count(proto.TypeFetchW) == 0 {
				mu.Lock()
				pre = append(pre, a)
				mu.Unlock()
			}
			return a, err
		}
		wipeSeed = func(b []byte) {
			if len(b) > 0 && tp.count(proto.TypeFetchW) == 0 {
				mu.Lock()
				wiped[&b[0]] = true
				mu.Unlock()
			}
			secmem.Wipe(b)
		}
		t.Cleanup(func() { groupGrantKeyOf, wipeSeed = items.GroupGrantKey, secmem.Wipe })
		tm.use("m2", item, "s3cret")
		mu.Lock()
		defer mu.Unlock()
		if len(pre) == 0 || tp.count(proto.TypeFetchW) != 1 {
			t.Fatalf("%d a_v rebuilt before the W fetch, %d fetches", len(pre), tp.count(proto.TypeFetchW))
		}
		for _, a := range pre {
			if !wiped[&a[0]] || !allZero(a) {
				t.Fatal("a_v was not wiped before the W fetch")
			}
		}
	})
}

// TestReportSentOnce (review m6): a report one sendReports is sending is
// not taken by another meanwhile (Use's and GroupJobs' sends race): it is
// sent once.
func TestReportSentOnce(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	c := tm.cl["m2"]
	tm.sync("m2")
	c.queueReport(proto.BadReport{What: proto.BadWrap, Group: testGroup, Rekey: 0, Signers: [][32]byte{tm.kid("m1")}})
	tp := tm.tap("m2")
	nested := false
	reportSendHook = func(proto.BadReport) error {
		if !nested {
			nested = true
			c.sendReportsNow(ctx(t)) // another send while this one is in flight
		}
		return nil
	}
	t.Cleanup(func() { reportSendHook = nil })
	c.sendReportsNow(ctx(t))
	if !nested {
		t.Fatal("the report was not sent")
	}
	if n := tp.count(proto.TypeReportBad); n != 1 || c.reportsWaiting() {
		t.Fatalf("%d sends, waiting %v", n, c.reportsWaiting())
	}
}

// TestReportFailureKeepsJobs (review m7): a report that fails to send at
// the start of a job round does not stop the jobs: the key is made, the
// failure audited, and the report still waits.
func TestReportFailureKeepsJobs(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2")
	c := tm.cl["m1"]
	c.queueReport(proto.BadReport{What: proto.BadWrap, Group: testGroup, Rekey: 0, Signers: [][32]byte{tm.kid("m2")}})
	reportSendHook = func(proto.BadReport) error { return errors.New("injected") }
	t.Cleanup(func() { reportSendHook = nil })
	tm.sync("m1")
	r, err := c.GroupJobs(ctx(t))
	if err != nil || len(r.Keys) != 1 {
		t.Fatalf("m1's jobs with a report failing: %+v %v", r, err)
	}
	if !c.reportsWaiting() || len(tm.auditDetails("team-group-key", "report-unsent")) == 0 {
		t.Fatal("the failed report was dropped or not audited")
	}
}
