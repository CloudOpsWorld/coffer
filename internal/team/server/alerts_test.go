package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// raise raises a under s.mu, as the server's own rules do, then sends it
// if it waits for a batch (FlushAlertsForTest).
func (f *fx) raise(a proto.Alert, cooldown bool) {
	f.s.mu.Lock()
	f.s.raise(a, cooldown)
	f.s.mu.Unlock()
	f.s.FlushAlertsForTest()
}

// alertsOf is the alerts id's mailbox holds, oldest first, each checked:
// signed by the node key under DomainAlert, for this team. The alerts
// waiting for a batch are sent first (FlushAlertsForTest).
func (f *fx) alertsOf(id *identity.Identity) []proto.Alert {
	f.t.Helper()
	f.s.FlushAlertsForTest()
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

// alertRecs is the alerts in the chain's KindAlert and KindAlertBatch
// records from index from on, each KindAlert record's Body checked as an
// alert, each batch's as an AlertBatch, each naming its record.
func (f *fx) alertRecs(from uint64) []proto.Alert {
	f.t.Helper()
	var out []proto.Alert
	for i, r := range f.chainRecs(from) {
		if r.Kind == chain.KindAlertBatch {
			f.s.mu.Lock()
			b, err := f.s.alertBatchOf(from + uint64(i))
			f.s.mu.Unlock()
			if err != nil || r.Actor != f.s.nodeID || len(r.Body) != proto.AlertBatchRecordSize || r.Subject != ([32]byte{}) ||
				r.Scope != "" || r.Item != ([16]byte{}) || r.V != 0 {
				f.t.Fatalf("record %d: batch %v, header %+v", from+uint64(i), err, r)
			}
			for _, a := range b.Alerts {
				if a.Chain != from+uint64(i) {
					f.t.Fatalf("record %d: alert names record %d", from+uint64(i), a.Chain)
				}
				out = append(out, a)
			}
			continue
		}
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
// an hour later, carries Suppressed 9 999. With many distinct keys of
// another rule each admin holds the held-alert cap (lowered to 16 here):
// the two request-burst alerts and the newest of the flooding rule. A
// member's request to that admin is still delivered (HeldFrom counts per
// sender).
func TestAlertDedupeAndCap(t *testing.T) {
	f := newFx(t)
	f.team()
	const held = 16
	f.s.maxHeldAlerts = held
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
	const n = 30
	for i := range n {
		f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: fmt.Sprintf("198.51.100.%d", i), Count: uint32(i + 1)}, true)
	}
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		l := f.alertsOf(id)
		if len(l) != held || l[0].Rule != proto.RuleRequestBurst || l[1].Rule != proto.RuleRequestBurst ||
			l[2].Count != n-(held-2)+1 || l[len(l)-1].Count != n {
			t.Fatalf("%d held (%+v); want %d: both request-burst alerts and the newest refused-connections ones", len(l), l, held)
		}
	}
	ver := f.putItem([16]byte{0xa1}, "ops", items.TierStandard)
	if perr := f.postRequest(f.m1, ver.Version.ItemID, [16]byte{0xa2}); perr != nil {
		t.Fatalf("a request to admins holding %d alerts: %v", held, perr)
	}
	if f.s.st.HeldFrom(kid(f.f1), kid(f.m1)) != 1 {
		t.Fatal("the request was not delivered")
	}
}

// TestAlertFloodThenAct (Review Focus 2): event alerts fill the quota
// (lowered to 16 here) and 44 more are evicted, then one request-burst
// alert is raised. Each admin holds the cap, the request-burst one among
// them, with Dropped 45 (cumulative, F6). Two admins with different
// eviction counts get bodies with different Dropped, each validly
// signed. The chain holds every alert, each with Dropped 0.
func TestAlertFloodThenAct(t *testing.T) {
	f := newFx(t)
	f.team()
	const held = 16
	f.s.maxHeldAlerts = held
	f.scopeAdmin(f.m2, "ops", true) // an admin of ops only, not of the team
	from := f.s.ChainLen()
	for i := range held + 44 {
		f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m1), Item: [16]byte{byte(i), byte(i >> 8)}, Count: 1}, false)
	}
	f.raise(proto.Alert{Rule: proto.RuleRequestBurst, Scope: "ops", Subject: kid(f.m1), Count: 30}, true)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m2} {
		l := f.alertsOf(id)
		last := l[len(l)-1]
		if len(l) != held || last.Rule != proto.RuleRequestBurst || last.Dropped != 45 {
			t.Fatalf("%d held, last %+v; want %d with the request-burst one last, Dropped 45", len(l), last, held)
		}
	}
	// The team admins alone get a team-wide alert, evicting one more
	// each: their count moves ahead of m2's.
	f.raise(proto.Alert{Rule: proto.RuleSettingChanged, Note: "thresholds changed"}, false)
	if n := len(f.alertsOf(f.m2)); n != held {
		t.Fatalf("m2 holds %d alerts after a team-wide one", n)
	}
	f.raise(proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops", Subject: kid(f.m1)}, false)
	a1, a2 := f.alertsOf(f.f1), f.alertsOf(f.m2) // each checked: signed by the node
	if d1, d2 := a1[len(a1)-1].Dropped, a2[len(a2)-1].Dropped; d1 != 47 || d2 != 46 {
		t.Fatalf("Dropped %d (team admin) and %d (scope admin), want 47 and 46", d1, d2)
	}
	recs := f.alertRecs(from)
	if len(recs) != held+47 {
		t.Fatalf("%d alerts in the chain, want %d", len(recs), held+47)
	}
	for _, a := range recs {
		if a.Dropped != 0 {
			t.Fatalf("a chain copy carries Dropped %d", a.Dropped)
		}
	}
}

// TestAlertRecordFailStillDelivered (F22): when an alert's record fails
// (its own KindAlert record, or the KindAlertBatch an alert about a member
// is sent in), the failure is logged and the alert is still delivered,
// naming no record (proto.NoChain); the next one names its record.
func TestAlertRecordFailStillDelivered(t *testing.T) {
	for _, c := range []struct {
		name, op, log string
		a             proto.Alert
	}{
		{"own record", "chain-alert", "stuck-tier", proto.Alert{Rule: proto.RuleStuckTier, Scope: "ops"}},
		{"batch", "chain-alert-batch", "alert batch", proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{0x61}}},
		{"batch file", "alert-batch", "alert batch", proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{0x61}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			f.team()
			var logged []string
			f.s.cfg.Logf = func(format string, a ...any) { logged = append(logged, fmt.Sprintf(format, a...)) }
			n := f.s.ChainLen()
			storeFail = func(op string) bool { return op == c.op }
			f.raise(c.a, false)
			storeFail = nil
			if f.s.ChainLen() != n {
				t.Fatal("a record was added although its write failed")
			}
			l := f.alertsOf(f.f1)
			if len(l) != 1 || l[0].Chain != proto.NoChain || l[0].Rule != c.a.Rule {
				t.Fatalf("alerts %+v, want the alert with no record", l)
			}
			if len(logged) != 1 || !strings.Contains(logged[0], c.log) || !strings.Contains(logged[0], "chain record failed") {
				t.Fatalf("logged %q", logged)
			}
			f.raise(c.a, false)
			if l := f.alertsOf(f.f1); len(l) != 2 || l[1].Chain != n {
				t.Fatalf("the next alert: %+v, want record %d", l[len(l)-1], n)
			}
		})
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
	got := f.s.alertRecipients("", [32]byte{})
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

// TestAlertCooldownBounded (fix round 1, Important 1; fix round 2, B and
// C): churning keys of one rule past its share (lowered to 4) never grows
// the rule's keys past it. A new key at the share is only counted in the
// rule's overflow; once the keys expire they are dropped with their
// counts moved to the overflow, and the next alert of the rule reports
// every count in its Note while its Suppressed stays its own key's.
func TestAlertCooldownBounded(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.alertKeysPerRule = 4
	src := func(i int) proto.Alert {
		return proto.Alert{Rule: proto.RuleRefusedConnections, Source: fmt.Sprintf("203.0.113.%d", i)}
	}
	for i := range 4 { // 4 keys, each with one suppressed raise
		f.raise(src(i), true)
		f.raise(src(i), true)
	}
	for i := 4; i < 10; i++ { // refused at the share: counted
		f.raise(src(i), true)
	}
	if n := f.s.alertKeys[proto.RuleRefusedConnections]; n != 4 || len(f.s.alertCools) != 4 {
		t.Fatalf("%d keys of the rule (%d in all), want the share 4", n, len(f.s.alertCools))
	}
	if n := len(f.alertsOf(f.f1)); n != 4 {
		t.Fatalf("%d alerts delivered, want 4", n)
	}
	f.clk.Add(AlertCooldown)
	for i := 10; i < 30; i++ { // churn: the first sweeps, the rest fill and overflow
		f.raise(src(i), true)
		if n := f.s.alertKeys[proto.RuleRefusedConnections]; n > 4 || len(f.s.alertCools) > 4 {
			t.Fatalf("%d keys after source %d", n, i)
		}
	}
	const more = " more alerts of this rule were counted, not sent"
	l := f.alertsOf(f.f1)
	if len(l) != 8 || l[4].Suppressed != 0 || l[4].Note != "10"+more || l[4].Source != "203.0.113.10" {
		t.Fatalf("after the hour: %d alerts, first new %+v; want Suppressed 0 and the 10 counts (4 expired, 6 refused) in the Note", len(l), l[4])
	}
	if l[5].Note != "" {
		t.Fatalf("the next alert %+v repeats the overflow", l[5])
	}
	f.clk.Add(AlertCooldown)
	f.raise(src(99), true)
	if l := f.alertsOf(f.f1); l[len(l)-1].Suppressed != 0 || l[len(l)-1].Note != "16"+more {
		t.Fatalf("refused-connections after the churn: %+v, want the 16 refused (sources 14-29) in the Note", l[len(l)-1])
	}
}

// TestAlertRuleShare (fix round 2, B): a rule that fills its share of the
// cooldown keys does not blind another rule: a new request-burst key is
// still raised, with no overflow of its own, while refused-connections'
// new keys stay counted. The overall cap still holds across the rules.
func TestAlertRuleShare(t *testing.T) {
	if got := alertKeyShare(MaxAlertKeys); got < 64 || got*numRules > MaxAlertKeys {
		t.Fatalf("share %d of %d keys over %d rules", got, MaxAlertKeys, numRules)
	}
	if got := alertKeyShare(10); got != 64 {
		t.Fatalf("share of 10 keys %d, want the floor 64", got)
	}
	f := newFx(t)
	f.team()
	f.s.alertKeysPerRule, f.s.maxAlertKeys = 4, 6
	for i := range 9 { // 4 keys, 5 refused
		f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: fmt.Sprintf("203.0.113.%d", i)}, true)
	}
	f.raise(proto.Alert{Rule: proto.RuleRequestBurst, Subject: kid(f.m1)}, true)
	l := f.alertsOf(f.f1)
	if len(l) != 5 || l[4].Rule != proto.RuleRequestBurst || l[4].Note != "" || l[4].Suppressed != 0 {
		t.Fatalf("%d alerts, last %+v; want request-burst raised with no overflow", len(l), l[len(l)-1])
	}
	f.raise(proto.Alert{Rule: proto.RuleRefusedConnections, Source: "198.51.100.1"}, true)
	f.raise(proto.Alert{Rule: proto.RuleRequestBurst, Subject: kid(f.m2)}, true)
	f.raise(proto.Alert{Rule: proto.RuleRequestBurst, Subject: kid(f.f2)}, true) // the overall cap 6
	if n, rc, rb := len(f.alertsOf(f.f1)), f.s.alertOverflow[proto.RuleRefusedConnections], f.s.alertOverflow[proto.RuleRequestBurst]; n != 6 || rc != 6 || rb != 1 || len(f.s.alertCools) != 6 {
		t.Fatalf("%d alerts, overflow %d and %d, %d keys; want 6, 6, 1, 6", n, rc, rb, len(f.s.alertCools))
	}
}

// TestOverflowNote (fix round 2, C): the overflow follows the alert's own
// note, which is cut so the whole fits MaxAlertNote.
func TestOverflowNote(t *testing.T) {
	if got := overflowNote("", 3); got != "3 more alerts of this rule were counted, not sent" {
		t.Fatalf("empty note: %q", got)
	}
	if got := overflowNote("tier x", 1); got != "tier x; 1 more alerts of this rule were counted, not sent" {
		t.Fatalf("note: %q", got)
	}
	long := overflowNote(strings.Repeat("é", proto.MaxAlertNote), ^uint32(0))
	if len(long) > proto.MaxAlertNote || !strings.HasSuffix(long, "4294967295 more alerts of this rule were counted, not sent") || !utf8.ValidString(long) {
		t.Fatalf("long note: %d bytes %q", len(long), long)
	}
	// The note is changed after raise's encode self-check: each must
	// still pass the strict decoder.
	for _, note := range []string{overflowNote("", 3), overflowNote("tier x", 1), long} {
		a := proto.Alert{TeamID: [16]byte{1}, Rule: proto.RuleRefusedConnections, Source: "192.0.2.1", Note: note, Chain: proto.NoChain}
		if _, err := proto.UnmarshalAlert(a.Marshal()); err != nil {
			t.Fatalf("note %q: %v", note, err)
		}
	}
}

// TestAlertHiddenFromSubject (fix round 2, A; P6-8 as amended): a team
// admin who is the subject of an alert sees nothing different: it gets
// no mail, and the batch the alert is sent in grows the chain by the one
// record an empty batch does, of the same size, which no one reads (the
// other admin, mailed the alert naming it, included). A subjectless
// KindAlert record about the subject (an old one) stays hidden from it.
func TestAlertHiddenFromSubject(t *testing.T) {
	f := newFx(t)
	f.team()
	batch := func() (uint64, []byte) {
		t.Helper()
		f.s.mu.Lock()
		i := uint64(len(f.s.chainLeaves))
		f.s.alertBatch()
		f.s.mu.Unlock()
		b, err := f.s.st.ChainRecord(i)
		if err != nil || f.s.ChainLen() != i+1 {
			t.Fatalf("batch %d: %v", i, err)
		}
		return i, b
	}
	mail := func(id *identity.Identity) int { return len(f.alertsOf(id)) }
	empty, eb := batch()
	f1Mail, f2Mail := mail(f.f1), mail(f.f2)
	f.s.mu.Lock()
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Subject: kid(f.f1)}, false)
	f.s.mu.Unlock()
	about, ab := batch()
	if len(ab) != len(eb) {
		t.Fatalf("the batch with the alert is %d bytes, an empty one %d", len(ab), len(eb))
	}
	if mail(f.f1) != f1Mail {
		t.Fatal("the subject was mailed")
	}
	l := f.alertsOf(f.f2)
	if mail(f.f2) != f2Mail+1 || l[len(l)-1].Chain != about {
		t.Fatalf("the other admin holds %+v, want the alert naming %d", l, about)
	}
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		if got := f.chainRead(f.sess(id), empty, about); len(got) != 0 {
			t.Fatalf("%x read the batches %v", kid(id), got)
		}
	}
	old := f.s.AppendChainForTest(chain.Record{Kind: chain.KindAlert, Time: f.clk.Now().Unix(), Actor: f.s.nodeID, Subject: kid(f.f1)})
	if got := f.chainRead(f.sess(f.f1), old); len(got) != 0 {
		t.Fatal("the subject read a KindAlert record about it")
	}
	if got := f.chainRead(f.sess(f.f2), old); !slices.Equal(got, []uint64{old}) {
		t.Fatal("the other admin did not read the KindAlert record")
	}
}

// TestDropsAdmins (fix round 2, D): only the entries that can take an
// admin role away run dropDemotedAlerts.
func TestDropsAdmins(t *testing.T) {
	want := map[teamlog.Kind]bool{
		teamlog.KindMemberRemove: true, teamlog.KindScopeAdminRemove: true,
		teamlog.KindTeamAdminRemove: true, teamlog.KindScopeDelete: true,
	}
	for k := teamlog.KindGenesis; k <= teamlog.KindGroupMembers; k++ {
		if got := dropsAdmins(k); got != want[k] {
			t.Errorf("%v: %v, want %v", k, got, want[k])
		}
	}
}

// TestAlertNotToSubject (fix round 1, ruling a): an alert is never mailed
// to its subject: a scope admin who is the subject gets none while the
// other admins do; a team admin who is the subject of a team-wide alert
// gets none; with no admin but the subject it is recorded only.
func TestAlertNotToSubject(t *testing.T) {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.raise(proto.Alert{Rule: proto.RuleLateUse, Scope: "ops", Subject: kid(f.m1)}, true)
	f.raise(proto.Alert{Rule: proto.RuleDecoy, Subject: kid(f.f1)}, false)
	want := map[*identity.Identity]int{f.f1: 1, f.f2: 2, f.m1: 0}
	for id, n := range want {
		if got := len(f.alertsOf(id)); got != n {
			k := kid(id)
			t.Errorf("%x holds %d alerts, want %d", k[:4], got, n)
		}
	}
	f.s.mu.Lock()
	cur := f.s.cur
	only := cur.Clone()
	only.TeamAdmins = map[[32]byte]bool{kid(f.f1): true}
	f.s.cur = only
	n := len(f.s.chainLeaves)
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Subject: kid(f.f1)}, false)
	f.s.alertBatch()
	f.s.cur = cur
	recorded, unsent := len(f.s.chainLeaves)-n, f.s.alertUnsent
	f.s.mu.Unlock()
	if recorded != 1 || unsent != 1 || len(f.alertsOf(f.f1)) != 1 || len(f.alertsOf(f.f2)) != 2 {
		t.Fatalf("subject the only admin: %d recorded, %d unsent", recorded, unsent)
	}
}

// TestDemotedAdminLosesAlerts (fix round 1, ruling b): removing an admin
// takes back the alerts waiting in its mailbox in the same step, and no
// other mail; the other admins keep theirs.
func TestDemotedAdminLosesAlerts(t *testing.T) {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m2)}, false)
	f.raise(proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops", Subject: kid(f.m2)}, false)
	if _, err := f.s.st.DeliverFrom(kid(f.m1), kid(f.m2), proto.MailRequest, []byte("req"), 0, false); err != nil {
		t.Fatal(err)
	}
	if n := len(f.alertsOf(f.m1)); n != 2 {
		t.Fatalf("m1 holds %d alerts as an admin", n)
	}
	f.scopeAdmin(f.m1, "ops", false)
	if n := len(f.alertsOf(f.m1)); n != 0 || f.s.st.HeldFrom(kid(f.m1), kid(f.m2)) != 1 {
		t.Fatalf("after the demotion m1 holds %d alerts, %d requests", n, f.s.st.HeldFrom(kid(f.m1), kid(f.m2)))
	}
	if n := len(f.alertsOf(f.f1)); n != 2 {
		t.Fatalf("f1 holds %d alerts", n)
	}
}

// TestAlertFloodKeepsOtherRule (fix round 1, ruling c): a flood of one
// event rule at the held cap evicts its own alerts, never the single
// alert of another rule.
func TestAlertFloodKeepsOtherRule(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.maxHeldAlerts = 8
	f.raise(proto.Alert{Rule: proto.RuleStuckTier, Scope: "ops", Note: "tier sensitive: 1 admin, needs 2"}, false)
	for i := range 40 {
		f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m1), Item: [16]byte{byte(i)}}, false)
	}
	l := f.alertsOf(f.f1)
	if len(l) != 8 || l[0].Rule != proto.RuleStuckTier || l[7].Dropped != 33 {
		t.Fatalf("held %d, first %+v, last Dropped %d; want 8 with the stuck-tier one kept", len(l), l[0], l[7].Dropped)
	}
}

// TestAlertEvictFailKeepsCap (fix round 1, minor 3): when the eviction
// fails the new alert is not delivered (counted), so the held cap holds.
func TestAlertEvictFailKeepsCap(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.maxHeldAlerts = 2
	for range 2 {
		f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops"}, false)
	}
	storeFail = func(op string) bool { return op == "evict-alert" }
	f.raise(proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops"}, false)
	storeFail = nil
	if l := f.alertsOf(f.f1); len(l) != 2 || l[1].Rule != proto.RuleDecoy {
		t.Fatalf("held %+v after a failed eviction", l)
	}
	f.raise(proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops"}, false)
	if l := f.alertsOf(f.f1); len(l) != 2 || l[1].Rule != proto.RuleBadWrap || l[1].Dropped != 2 {
		t.Fatalf("next alert %+v, want Dropped 2 (the refused one and the evicted one)", l[len(l)-1])
	}
}

// TestAlertTextCleaned (fix round 1, minor 2): an alert whose text would
// not encode is raised with its text made safe, not dropped, and its
// chain record holds the same text.
func TestAlertTextCleaned(t *testing.T) {
	f := newFx(t)
	f.team()
	from := f.s.ChainLen()
	f.raise(proto.Alert{Rule: proto.RuleBadWrap, Scope: "ops", Note: " line one\nline two\u202e " + strings.Repeat("x", 300)}, false)
	l := f.alertsOf(f.f1)
	if len(l) != 1 || !strings.HasPrefix(l[0].Note, "line one?line two?") || len(l[0].Note) > proto.MaxAlertNote {
		t.Fatalf("alerts %+v", l)
	}
	if recs := f.alertRecs(from); len(recs) != 1 || recs[0].Note != l[0].Note {
		t.Fatalf("chain copy %+v", recs)
	}
}

// TestStuckNote (fix round 1, minor 5): the stuck-tier note, singular and
// plural.
func TestStuckNote(t *testing.T) {
	for _, c := range []struct {
		t    teamlog.StuckTier
		want string
	}{
		{teamlog.StuckTier{Scope: "ops", Tier: teamlog.TierSensitive, Admins: 1, K: 1}, "tier sensitive: 1 admin, needs 2"},
		{teamlog.StuckTier{Scope: "ops", Tier: teamlog.TierSensitive, Admins: 2, K: 2}, "tier sensitive: 2 admins, needs 3"},
		{teamlog.StuckTier{Scope: "ops", Tier: teamlog.TierStandard, Admins: 0, K: 1}, "tier standard: 0 admins, needs 2"},
	} {
		if got := stuckNote(c.t); got != c.want {
			t.Errorf("%+v: %q, want %q", c.t, got, c.want)
		}
	}
}
