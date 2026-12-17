package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// raise raises a under s.mu, as the server's own rules do.
func (f *fx) raise(a proto.Alert, cooldown bool) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	f.s.raise(a, cooldown)
}

// alertsOf is the alerts id's mailbox holds, oldest first, each checked:
// signed by the node key under DomainAlert, for this team.
func (f *fx) alertsOf(id *identity.Identity) []proto.Alert {
	f.t.Helper()
	ms, err := f.s.st.Mailbox(kid(id), 0, 1<<20, 1<<30)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []proto.Alert
	for _, m := range ms {
		if m.Kind != proto.MailAlert {
			continue
		}
		out = append(out, f.checkAlert(m.Body))
	}
	return out
}

// checkAlert verifies a signed alert body and decodes it.
func (f *fx) checkAlert(b []byte) proto.Alert {
	f.t.Helper()
	sg, err := wire.UnmarshalSigned(b)
	if err != nil {
		f.t.Fatal(err)
	}
	if sg.Domain != proto.DomainAlert || sg.Verify(f.node.pub) != nil {
		f.t.Fatalf("alert not signed by the node under %s", proto.DomainAlert)
	}
	a, err := proto.UnmarshalAlert(sg.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	if a.TeamID != testTeam {
		f.t.Fatalf("alert for team %x", a.TeamID)
	}
	return a
}

// alertRecs is the alerts in the chain's KindAlert records from index
// from on, each record's Body checked as an alert.
func (f *fx) alertRecs(from uint64) []proto.Alert {
	f.t.Helper()
	var out []proto.Alert
	for i, r := range f.chainRecs(from) {
		if r.Kind != chain.KindAlert {
			continue
		}
		a := f.checkAlert(r.Body)
		if a.Chain != from+uint64(i) || r.Actor != f.s.nodeID {
			f.t.Fatalf("record %d: alert names record %d, actor %x", from+uint64(i), a.Chain, r.Actor[:4])
		}
		out = append(out, a)
	}
	return out
}

// TestAlertDedupeAndCap (Review Focus 2): 10 000 raises of one rate-rule
// key give one alert per admin and none to a plain member; the next one,
// an hour later, carries Suppressed 9 999. With 300 distinct keys each
// admin holds MaxHeldAlerts, the newest. A member's request to that admin
// is still delivered (HeldFrom counts per sender).
func TestAlertDedupeAndCap(t *testing.T) {
	f := newFx(t)
	f.team()
	burst := proto.Alert{Rule: proto.RuleRequestBurst, Scope: "ops", Subject: kid(f.m1), Count: 20}
	for range 10_000 {
		f.raise(burst, true)
	}
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		if l := f.alertsOf(id); len(l) != 1 || l[0].Suppressed != 0 || l[0].Rule != proto.RuleRequestBurst || l[0].Subject != kid(f.m1) {
			t.Fatalf("after 10 000 raises: %+v", l)
		}
	}
	if l := f.alertsOf(f.m1); len(l) != 0 {
		t.Fatalf("the subject, a plain member, got %d alerts", len(l))
	}
	f.clk.Add(AlertCooldown)
	f.raise(burst, true)
	l := f.alertsOf(f.f1)
	if len(l) != 2 || l[1].Suppressed != 9_999 {
		t.Fatalf("an hour later: %+v, want Suppressed 9999", l)
	}
	// Another source is another key (F5); a key's cooldown is exactly
	// AlertCooldown.
	f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: "192.0.2.1"}, true)
	f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: "192.0.2.2"}, true)
	f.clk.Add(AlertCooldown - 1)
	f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: "192.0.2.2"}, true)
	if n := len(f.alertsOf(f.f1)); n != 4 {
		t.Fatalf("%d alerts after two sources, want 4", n)
	}
	f.clk.Add(1)
	f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: "192.0.2.2"}, true)
	if l := f.alertsOf(f.f1); len(l) != 5 || l[4].Suppressed != 1 || l[4].Source != "192.0.2.2" {
		t.Fatalf("after the cooldown: %+v", l[len(l)-1])
	}
	for i := range 300 {
		f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: fmt.Sprintf("198.51.100.%d", i), Count: uint32(i)}, true)
	}
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		l := f.alertsOf(id)
		if len(l) != MaxHeldAlerts || l[0].Count != 300-MaxHeldAlerts || l[len(l)-1].Count != 299 {
			t.Fatalf("%d held, first count %d, last %d; want the newest %d", len(l), l[0].Count, l[len(l)-1].Count, MaxHeldAlerts)
		}
	}
	ver := f.putItem([16]byte{0xa1}, "ops", items.TierStandard)
	if perr := f.postRequest(f.m1, ver.Version.ItemID, [16]byte{0xa2}); perr != nil {
		t.Fatalf("a request to admins holding %d alerts: %v", MaxHeldAlerts, perr)
	}
	if f.s.st.HeldFrom(kid(f.f1), kid(f.m1)) != 1 {
		t.Fatal("the request was not delivered")
	}
}

// TestAlertFloodThenAct (Review Focus 2): 300 event alerts fill the
// quota, then one request-burst alert is raised. Each admin holds
// MaxHeldAlerts alerts, the request-burst one among them, with Dropped 45
// (cumulative, F6). Two admins with different eviction counts get bodies
// with different Dropped, each validly signed. The chain holds every
// alert, each with Dropped 0.
func TestAlertFloodThenAct(t *testing.T) {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m2, "ops", true) // an admin of ops only, not of the team
	from := f.s.ChainLen()
	for i := range 300 {
		f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m1), Item: [16]byte{byte(i), byte(i >> 8)}, Count: 1}, false)
	}
	f.raise(proto.Alert{Rule: proto.RuleRequestBurst, Scope: "ops", Subject: kid(f.m1), Count: 30}, true)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m2} {
		l := f.alertsOf(id)
		last := l[len(l)-1]
		if len(l) != MaxHeldAlerts || last.Rule != proto.RuleRequestBurst || last.Dropped != 45 {
			t.Fatalf("%d held, last %+v; want %d with the request-burst one last, Dropped 45", len(l), last, MaxHeldAlerts)
		}
	}
	// The team admins alone get a team-wide alert, evicting one more
	// each: their count moves ahead of m2's.
	f.raise(proto.Alert{Rule: proto.RuleSettingChanged, Note: "thresholds changed"}, false)
	if n := len(f.alertsOf(f.m2)); n != MaxHeldAlerts {
		t.Fatalf("m2 holds %d alerts after a team-wide one", n)
	}
	f.raise(proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops", Subject: kid(f.m1)}, false)
	a1, a2 := f.alertsOf(f.f1), f.alertsOf(f.m2) // each checked: signed by the node
	if d1, d2 := a1[len(a1)-1].Dropped, a2[len(a2)-1].Dropped; d1 != 47 || d2 != 46 {
		t.Fatalf("Dropped %d (team admin) and %d (scope admin), want 47 and 46", d1, d2)
	}
	recs := f.alertRecs(from)
	if len(recs) != 303 {
		t.Fatalf("%d alerts in the chain, want 303", len(recs))
	}
	for _, a := range recs {
		if a.Dropped != 0 {
			t.Fatalf("a chain copy carries Dropped %d", a.Dropped)
		}
	}
}

// TestAlertRecordFailStillDelivered (F22): when the KindAlert record
// fails, the failure is logged and the alert is still delivered, naming
// no record (proto.NoChain).
func TestAlertRecordFailStillDelivered(t *testing.T) {
	f := newFx(t)
	f.team()
	var logged []string
	f.s.cfg.Logf = func(format string, a ...any) { logged = append(logged, fmt.Sprintf(format, a...)) }
	n := f.s.ChainLen()
	storeFail = func(op string) bool { return op == "chain-alert" }
	f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m1)}, false)
	storeFail = nil
	if f.s.ChainLen() != n {
		t.Fatal("a record was added although its write failed")
	}
	l := f.alertsOf(f.f1)
	if len(l) != 1 || l[0].Chain != proto.NoChain || l[0].Rule != proto.RuleDecoy {
		t.Fatalf("alerts %+v, want the decoy alert with no record", l)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "decoy") || !strings.Contains(logged[0], "chain record failed") {
		t.Fatalf("logged %q", logged)
	}
	f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m1)}, false)
	if l := f.alertsOf(f.f1); len(l) != 2 || l[1].Chain != n {
		t.Fatalf("the next alert: %+v, want record %d", l[len(l)-1], n)
	}
}

// TestAlertRecipients: a scope alert reaches the scope's admins and the
// team admins, never a plain member; a scope-less alert reaches only the
// team admins.
func TestAlertRecipients(t *testing.T) {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.addMember(f.m2, "m2", "eng")
	f.raise(proto.Alert{Rule: proto.RuleLateUse, Scope: "ops", Subject: kid(f.m2)}, true)
	f.raise(proto.Alert{Rule: proto.RuleSettingChanged}, false)
	want := map[*identity.Identity]int{f.f1: 2, f.f2: 2, f.m1: 1, f.m2: 0}
	for id, n := range want {
		if got := len(f.alertsOf(id)); got != n {
			k := kid(id)
			t.Errorf("%x holds %d alerts, want %d", k[:4], got, n)
		}
	}
	if l := f.alertsOf(f.m1); len(l) == 1 && l[0].Scope != "ops" {
		t.Errorf("the scope admin got %+v", l[0])
	}
	f.s.mu.Lock()
	got := f.s.alertRecipients("")
	f.s.mu.Unlock()
	if len(got) != 2 || !slices.Contains(got, kid(f.f1)) || !slices.Contains(got, kid(f.f2)) {
		t.Fatalf("scope-less recipients %x", got)
	}
}

// stuckSetup: m1 is an admin of ops and ops's sensitive tier needs k = 2
// (3 admins: f1, f2, m1), so removing m1 as an admin makes it stuck.
func (f *fx) stuckSetup() {
	f.t.Helper()
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.setPolicy("ops", items.TierSensitive, 2)
}

// TestStuckTierAlert: an admin removal that makes ops's sensitive tier
// stuck raises one stuck-tier alert to ops's admins; a second removal
// that leaves it stuck raises none.
func TestStuckTierAlert(t *testing.T) {
	f := newFx(t)
	f.stuckSetup()
	if n := len(f.alertsOf(f.f1)); n != 0 {
		t.Fatalf("%d alerts before the removal", n)
	}
	f.scopeAdmin(f.m1, "ops", false)
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		l := f.alertsOf(id)
		if len(l) != 1 || l[0].Rule != proto.RuleStuckTier || l[0].Scope != "ops" || l[0].Note != "tier sensitive: 2 admins, needs 3" {
			t.Fatalf("alerts %+v", l)
		}
	}
	if n := len(f.alertsOf(f.m1)); n != 0 {
		t.Fatalf("the removed admin got %d alerts", n)
	}
	f.removeMember(f.m2, "ops")
	if n := len(f.alertsOf(f.f1)); n != 1 {
		t.Fatalf("%d alerts after a removal that left the tier stuck, want 1", n)
	}
}

// TestStuckTierNotAlertedOnFailedAppend (F22): a removal that would make
// a tier stuck but whose AppendLog fails raises no alert.
func TestStuckTierNotAlertedOnFailedAppend(t *testing.T) {
	f := newFx(t)
	f.stuckSetup()
	n := f.s.ChainLen()
	storeFail = func(op string) bool { return op == "append-log" }
	f.refused(f.sess(f.f1), proto.TypeAppendLog, f.scopeAdminEntry(f.m1, "ops", false).Marshal(), proto.CodeInternal)
	storeFail = nil
	if l := f.alertsOf(f.f1); len(l) != 0 || f.s.ChainLen() != n {
		t.Fatalf("alerts %+v after a failed append (chain %d, was %d)", l, f.s.ChainLen(), n)
	}
}
