package server

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"coffer/internal/team/chain"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// settingsFx is the team (f1 and f2 team admins, m1 and m2 in ops) with
// m1 an admin of ops, and a co-signed head: settings are judged at the
// co-signed state too.
func settingsFx(t *testing.T) *fx {
	f := newFx(t)
	f.team()
	f.scopeAdmin(f.m1, "ops", true)
	f.publish()
	return f
}

// publish has the witness co-sign a head over the log as it is now (a
// fresh candidate if the log has not moved).
func (f *fx) publish() {
	f.t.Helper()
	f.s.tick(f.clk.Add(RepublishAfter))
	if !f.cosign(f.wit) {
		f.t.Fatal("the witness did not co-sign the head")
	}
}

// rulesAt is an alert-rules setting at seq: the defaults with edit
// applied, signed at log size 1 (the genesis: the founders f1 and f2 are
// its team admins).
func rulesAt(seq uint64, edit func(rs []proto.RuleSetting)) proto.Setting {
	rs := proto.DefaultRules()
	if edit != nil {
		edit(rs)
	}
	return proto.Setting{TeamID: testTeam, Kind: proto.SettingAlertRules, Seq: seq, LogSize: 1, Rules: rs}
}

// size is the published head's log size.
func (f *fx) size() uint64 {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	return f.s.pub.Seq
}

// decoyAt is a decoy mark (or unmark) of item in scope at seq, signed at
// the published head's size.
func (f *fx) decoyAt(seq uint64, scope string, item [16]byte, mark bool) proto.Setting {
	return proto.Setting{TeamID: testTeam, Kind: proto.SettingDecoy, Seq: seq, LogSize: f.size(), Scope: scope, Item: item, Decoy: mark}
}

// burst sets request-burst's N.
func burst(n uint32) func(rs []proto.RuleSetting) {
	return func(rs []proto.RuleSetting) { rs[0].N = n }
}

// signedSetting is the TypePostSetting body of st signed by id.
func signedSetting(id *identity.Identity, st proto.Setting) []byte {
	return proto.Blob{Data: wire.Sign(id.Sign, proto.DomainSetting, st.Marshal()).Marshal()}.Marshal()
}

// postSetting posts st signed by id.
func (f *fx) postSetting(id *identity.Identity, st proto.Setting) (proto.SettingResult, *proto.Error) {
	f.t.Helper()
	resp, perr, _ := call(f.t, f.s, f.sess(id), proto.TypePostSetting, signedSetting(id, st))
	if perr != nil {
		return proto.SettingResult{}, perr
	}
	r, err := proto.UnmarshalSettingResult(resp)
	if err != nil {
		f.t.Fatal(err)
	}
	return r, nil
}

// wantResult posts st as id and requires the answer.
func (f *fx) wantResult(id *identity.Identity, st proto.Setting, applied bool, have uint8) {
	f.t.Helper()
	r, perr := f.postSetting(id, st)
	if perr != nil || r != (proto.SettingResult{Applied: applied, Have: have, Need: 2}) {
		f.t.Fatalf("post setting: %+v %v, want applied %v with %d of 2", r, perr, applied, have)
	}
}

// wantRefused posts st as id and requires a refusal with code.
func (f *fx) wantRefused(id *identity.Identity, st proto.Setting, code uint16) *proto.Error {
	f.t.Helper()
	_, perr := f.postSetting(id, st)
	if perr == nil || perr.Code != code {
		f.t.Fatalf("post setting: %v, want code %d", perr, code)
	}
	return perr
}

// settingsOf is id's TypeSettings answer.
func (f *fx) settingsOf(id *identity.Identity, kind uint8, scope string) []proto.SettingEntry {
	f.t.Helper()
	l, err := proto.UnmarshalSettingList(f.ok(f.sess(id), proto.TypeSettings, proto.SettingsReq{Kind: kind, Scope: scope}.Marshal()))
	if err != nil {
		f.t.Fatal(err)
	}
	return l.Entries
}

// serverRules is the server's thresholds now.
func (f *fx) serverRules() []proto.RuleSetting {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	var out []proto.RuleSetting
	for _, r := range proto.DefaultRules() {
		out = append(out, f.s.rules[r.Rule])
	}
	return out
}

// TestLooseningRefused (P6-9): a rules setting that raises request-burst's
// N is refused as not implemented, from either team admin: it never waits
// for a second signature, and nothing changes.
func TestLooseningRefused(t *testing.T) {
	f := settingsFx(t)
	loose := rulesAt(1, burst(21))
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		perr := f.wantRefused(id, loose, proto.CodeNotImplemented)
		if !strings.Contains(perr.Msg, "loosening an alert threshold needs security keys (plan 4)") {
			t.Fatalf("message %q", perr.Msg)
		}
	}
	// Tightening one field and loosening another is loosening.
	f.wantRefused(f.f1, rulesAt(1, func(rs []proto.RuleSetting) { rs[0].N, rs[0].Window = 10, 600 }), proto.CodeNotImplemented)
	if l := f.settingsOf(f.f1, proto.SettingAlertRules, ""); len(l) != 0 {
		t.Fatalf("settings after refusals: %+v", l)
	}
	if got := f.serverRules(); !slices.Equal(got, proto.DefaultRules()) {
		t.Fatalf("rules changed: %+v", got)
	}
	// Once tightened to 10, going back to 15 is loosening too.
	f.wantResult(f.f1, rulesAt(1, burst(10)), false, 1)
	f.wantResult(f.f2, rulesAt(1, burst(10)), true, 2)
	f.wantRefused(f.f1, rulesAt(2, burst(15)), proto.CodeNotImplemented)
}

// TestSettingTwoAdmins (P6-14): one team admin's setting waits (1 of 2),
// the same admin again stays at 1, a second team admin applies it; a
// scope admin who is not a team admin is refused; a different body at
// the same Seq is refused (not retryable, F21); an old Seq is refused;
// another team's or another domain's setting is refused.
func TestSettingTwoAdmins(t *testing.T) {
	f := settingsFx(t)
	st := rulesAt(1, burst(10))
	f.wantResult(f.f1, st, false, 1)
	f.wantResult(f.f1, st, false, 1)
	f.wantRefused(f.m1, st, proto.CodeNotAdmin)
	f.wantRefused(f.m2, st, proto.CodeNotAdmin)
	other := rulesAt(1, burst(12))
	perr := f.wantRefused(f.f2, other, proto.CodeRefused)
	if !strings.Contains(perr.Msg, "another change is waiting: see coffer team alerts rules") || perr.Retryable() {
		t.Fatalf("a different body: %q (retryable %v)", perr.Msg, perr.Retryable())
	}
	if l := f.settingsOf(f.f2, proto.SettingAlertRules, ""); len(l) != 1 || !l[0].Pending || len(l[0].Sigs) != 1 || l[0].Sigs[0].Signer != kid(f.f1) {
		t.Fatalf("pending list %+v", l)
	}
	from := f.s.ChainLen()
	f.wantResult(f.f2, st, true, 2)
	if got := f.serverRules(); got[0].N != 10 {
		t.Fatalf("rules after apply %+v", got)
	}
	l := f.settingsOf(f.f1, proto.SettingAlertRules, "")
	if len(l) != 1 || l[0].Pending || len(l[0].Sigs) != 2 || string(l[0].Body) != string(st.Marshal()) {
		t.Fatalf("applied list %+v", l)
	}
	for _, sg := range l[0].Sigs {
		m := f.s.cur.Members[sg.Signer]
		if sg.Verify(m.Public.Sign) != nil {
			t.Fatalf("stored signature of %x does not verify", sg.Signer[:4])
		}
	}
	// One KindSetting record, by the admin who completed it, bound to the
	// body; read by team admins only.
	var recs []chain.Record
	for _, r := range f.chainRecs(from) {
		if r.Kind == chain.KindSetting {
			recs = append(recs, r)
		}
	}
	if len(recs) != 1 || recs[0].Actor != kid(f.f2) || recs[0].V != 1 || recs[0].Scope != "" || recs[0].Digest != sha256.Sum256(st.Marshal()) {
		t.Fatalf("setting records %+v", recs)
	}
	if e, err := proto.UnmarshalSettingEntry(recs[0].Body); err != nil || e.Pending || len(e.Sigs) != 2 {
		t.Fatalf("record body %+v %v", e, err)
	}
	f.publish()
	f.s.mu.Lock()
	reads := []bool{f.s.canRead(kid(f.f1), recs[0]), f.s.canRead(kid(f.m1), recs[0]), f.s.canRead(kid(f.m2), recs[0])}
	f.s.mu.Unlock()
	if !slices.Equal(reads, []bool{true, false, false}) {
		t.Fatalf("record read by team admin, scope admin, member: %v", reads)
	}
	// An old Seq replayed, and the next one skipped.
	f.wantRefused(f.f1, st, proto.CodeRefused)
	f.wantRefused(f.f1, rulesAt(3, burst(9)), proto.CodeRefused)
	// Another team, another domain, a signature by someone else.
	alien := rulesAt(2, burst(9))
	alien.TeamID[0] ^= 1
	f.wantRefused(f.f1, alien, proto.CodeRefused)
	wrong := proto.Blob{Data: wire.Sign(f.f1.Sign, proto.DomainAlert, rulesAt(2, burst(9)).Marshal()).Marshal()}.Marshal()
	f.refused(f.sess(f.f1), proto.TypePostSetting, wrong, proto.CodeRefused)
	f.refused(f.sess(f.f2), proto.TypePostSetting, signedSetting(f.f1, rulesAt(2, burst(9))), proto.CodeRefused)
	// A setting that changes nothing.
	f.wantRefused(f.f1, rulesAt(2, burst(10)), proto.CodeRefused)
}

// TestSettingDemotedAdmin: a signer who is no longer a team admin when
// the second signature arrives does not count; an admin added by an
// entry not yet co-signed does not count until a head covers it (judged
// at the co-signed state and the newer one, whichever is stricter), even
// one who was an admin at the setting's log size.
func TestSettingDemotedAdmin(t *testing.T) {
	f := settingsFx(t)
	f.apply(mkEntry(teamlog.KindTeamAdminAdd, teamlog.TeamAdminChange{Header: f.header(), Key: kid(f.m2)}.Marshal(), f.f1, f.f2))
	st := rulesAt(1, burst(10))
	f.wantRefused(f.m2, st, proto.CodeNotAdmin) // not co-signed yet
	f.publish()
	st.LogSize = f.size() // m2 is a team admin there
	f.wantResult(f.f1, st, false, 1)
	h := f.header()
	h.Proposer = kid(f.f2)
	f.apply(mkEntry(teamlog.KindTeamAdminRemove, teamlog.TeamAdminChange{Header: h, Key: kid(f.f1)}.Marshal(), f.f2, f.m2))
	f.wantResult(f.f2, st, false, 1) // f1's signature no longer counts
	f.publish()
	f.wantResult(f.m2, st, true, 2)
	l := f.settingsOf(f.f2, proto.SettingAlertRules, "")
	if len(l) != 1 || len(l[0].Sigs) != 2 || slices.ContainsFunc(l[0].Sigs, func(s wire.Signed) bool { return s.Signer == kid(f.f1) }) {
		t.Fatalf("applied with %+v", l)
	}
	// f1, demoted at the co-signed head, promoted again by an entry not
	// co-signed yet: its signature at st's log size, where it was an
	// admin, does not count until a head covers the promotion.
	h = f.header()
	h.Proposer = kid(f.f2)
	f.apply(mkEntry(teamlog.KindTeamAdminAdd, teamlog.TeamAdminChange{Header: h, Key: kid(f.f1)}.Marshal(), f.f2, f.m2))
	again := rulesAt(2, burst(9))
	again.LogSize = st.LogSize
	f.wantRefused(f.f1, again, proto.CodeNotAdmin)
	f.publish()
	f.wantResult(f.f1, again, false, 1)
}

// TestSettingLogSize (T6-1): a setting is signed at a log size no later
// than the published head's; each signer must have been eligible there
// (and still be now). One signed at a size the server's role history does
// not cover is refused; the history is rebuilt at load. An applied
// setting stays listed after a signer is demoted.
func TestSettingLogSize(t *testing.T) {
	f := settingsFx(t)
	st := rulesAt(1, burst(10))
	st.LogSize = f.size() + 1
	if perr := f.wantRefused(f.f1, st, proto.CodeRefused); !strings.Contains(perr.Msg, "past the published head") {
		t.Fatalf("a log size past the head: %q", perr.Msg)
	}
	f.apply(mkEntry(teamlog.KindTeamAdminAdd, teamlog.TeamAdminChange{Header: f.header(), Key: kid(f.m2)}.Marshal(), f.f1, f.f2))
	f.publish()
	if perr := f.wantRefused(f.m2, rulesAt(1, burst(10)), proto.CodeNotAdmin); !strings.Contains(perr.Msg, "at log size 1") {
		t.Fatalf("an admin now, not at the log size: %q", perr.Msg)
	}
	st.LogSize = f.size()
	f.wantResult(f.m2, st, false, 1)
	f.wantResult(f.f1, st, true, 2)
	// m2 demoted: the applied setting is still listed with both signers.
	h := f.header()
	h.Proposer = kid(f.f2)
	f.apply(mkEntry(teamlog.KindTeamAdminRemove, teamlog.TeamAdminChange{Header: h, Key: kid(f.m2)}.Marshal(), f.f1, f.f2))
	f.publish()
	if l := f.settingsOf(f.f1, proto.SettingAlertRules, ""); len(l) != 1 || l[0].Pending || len(l[0].Sigs) != 2 {
		t.Fatalf("applied after a signer's demotion: %+v", l)
	}
	// A size the role history does not cover is refused; a load rebuilds it.
	f.s.mu.Lock()
	f.s.roles = teamlog.RoleHistory{}
	f.s.mu.Unlock()
	next := rulesAt(2, burst(9))
	next.LogSize = st.LogSize
	if perr := f.wantRefused(f.f1, next, proto.CodeRefused); !strings.Contains(perr.Msg, "no roles known at log size") {
		t.Fatalf("an uncovered size: %q", perr.Msg)
	}
	f.reopen()
	f.publish()
	// N2: the applied setting's log size is the floor of the next one's,
	// also after a restart.
	back := next
	back.LogSize = st.LogSize - 1
	if perr := f.wantRefused(f.f1, back, proto.CodeRefused); !strings.Contains(perr.Msg, "before the last applied one") {
		t.Fatalf("an older log size: %q", perr.Msg)
	}
	f.wantResult(f.f1, next, false, 1)
}

// TestSettingPendingExpires (P6-22): a pending setting is gone after
// PendingLife, and after a restart.
func TestSettingPendingExpires(t *testing.T) {
	f := settingsFx(t)
	st := rulesAt(1, burst(10))
	f.wantResult(f.f1, st, false, 1)
	f.clk.Add(PendingLife - 1)
	if l := f.settingsOf(f.f2, proto.SettingAlertRules, ""); len(l) != 1 {
		t.Fatalf("before PendingLife: %+v", l)
	}
	f.clk.Add(1)
	if l := f.settingsOf(f.f2, proto.SettingAlertRules, ""); len(l) != 0 {
		t.Fatalf("after PendingLife: %+v", l)
	}
	f.wantResult(f.f2, rulesAt(1, burst(12)), false, 1) // the slot is free
	f.reopen()
	if l := f.settingsOf(f.f1, proto.SettingAlertRules, ""); len(l) != 0 {
		t.Fatalf("after a restart: %+v", l)
	}
	f.wantResult(f.f1, st, false, 1)
}

// TestSettingsReload (P6-23): applied rules survive a restart, and the
// next setting must take the sequence after them.
func TestSettingsReload(t *testing.T) {
	f := settingsFx(t)
	st := rulesAt(1, func(rs []proto.RuleSetting) { rs[0].N = 10; rs[4].Window = 1200 })
	f.wantResult(f.f1, st, false, 1)
	f.wantResult(f.f2, st, true, 2)
	f.reopen()
	if got := f.serverRules(); !slices.Equal(got, st.Rules) {
		t.Fatalf("rules after a restart %+v, want %+v", got, st.Rules)
	}
	if l := f.settingsOf(f.f1, proto.SettingAlertRules, ""); len(l) != 1 || l[0].Pending {
		t.Fatalf("list after a restart %+v", l)
	}
	f.publish()
	f.wantRefused(f.f1, st, proto.CodeRefused)
	f.wantResult(f.f1, rulesAt(2, func(rs []proto.RuleSetting) { rs[0].N = 9; rs[4].Window = 1200 }), false, 1)
}

// TestSettingChangedAlert (P6-9): an applied rules setting alerts every
// team admin, never a scope admin or a member, with each changed field
// old → new in the note; the note of the largest change fits uncut.
func TestSettingChangedAlert(t *testing.T) {
	f := settingsFx(t)
	st := rulesAt(1, func(rs []proto.RuleSetting) { rs[0].N, rs[0].Window = 10, 7200; rs[2].Share = 70 })
	f.wantResult(f.f1, st, false, 1)
	if l := f.alertsOf(f.f1); len(l) != 0 {
		t.Fatalf("alert before the setting applied: %+v", l)
	}
	f.wantResult(f.f2, st, true, 2)
	const note = "seq 1: request-burst n 20→10 window 3600→7200; late-use share 80→70"
	for _, id := range []*identity.Identity{f.f1, f.f2} {
		l := f.alertsOf(id)
		if len(l) != 1 || l[0].Rule != proto.RuleSettingChanged || l[0].Note != note || l[0].Scope != "" || l[0].Subject != ([32]byte{}) {
			t.Fatalf("team admin's alerts %+v", l)
		}
	}
	for _, id := range []*identity.Identity{f.m1, f.m2} {
		if l := f.alertsOf(id); len(l) != 0 {
			t.Fatalf("a non-team-admin got %+v", l)
		}
	}
	// The largest change: every field from its loosest to its tightest
	// bound, at the largest sequence.
	loosest := []proto.RuleSetting{
		{Rule: proto.RuleRequestBurst, N: 500, Window: 600},
		{Rule: proto.RuleOffHours, N: 1000, Share: 1},
		{Rule: proto.RuleLateUse, N: 100, Share: 100, Part: 5},
		{Rule: proto.RuleAfterDenial, N: 10, Window: 3600},
		{Rule: proto.RuleRefusedConnections, N: 100_000, Window: 60},
	}
	tightest := []proto.RuleSetting{
		{Rule: proto.RuleRequestBurst, N: 3, Window: 86400},
		{Rule: proto.RuleOffHours, N: 10, Share: 20},
		{Rule: proto.RuleLateUse, N: 2, Share: 50, Part: 50},
		{Rule: proto.RuleAfterDenial, N: 1, Window: 30 * 86400},
		{Rule: proto.RuleRefusedConnections, N: 10, Window: 86400},
	}
	n := rulesNote(^uint64(0), loosest, tightest)
	if len(n) > proto.MaxAlertNote || cleanAlertText(n, proto.MaxAlertNote) != n || strings.Count(n, "→") != 11 {
		t.Fatalf("largest note (%d bytes) does not fit uncut: %q", len(n), n)
	}
}

// TestSettingsAdminsOnly: a plain member's TypeSettings answers an empty
// list for the rules and for a scope's decoys (never CodeNotAdmin); a
// scope admin reads its scope's decoys but not the rules.
func TestSettingsAdminsOnly(t *testing.T) {
	f := settingsFx(t)
	ver := f.putItem([16]byte{0xbe}, "ops", items.TierStandard)
	st := rulesAt(1, burst(10))
	f.wantResult(f.f1, st, false, 1)
	f.wantResult(f.f2, st, true, 2)
	decoy := f.decoyAt(1, "ops", ver.Version.ItemID, true)
	f.wantResult(f.m1, decoy, false, 1)
	f.wantResult(f.f1, rulesAt(2, burst(9)), false, 1)
	if l := f.settingsOf(f.m2, proto.SettingAlertRules, ""); len(l) != 0 {
		t.Fatalf("a member read the rules: %+v", l)
	}
	if l := f.settingsOf(f.m2, proto.SettingDecoy, "ops"); len(l) != 0 {
		t.Fatalf("a member read the decoys: %+v", l)
	}
	if l := f.settingsOf(f.m1, proto.SettingAlertRules, ""); len(l) != 0 {
		t.Fatalf("a scope admin read the rules: %+v", l)
	}
	if l := f.settingsOf(f.m1, proto.SettingDecoy, "ops"); len(l) != 1 || !l[0].Pending {
		t.Fatalf("the scope admin's decoys: %+v", l)
	}
	if l := f.settingsOf(f.f2, proto.SettingAlertRules, ""); len(l) != 2 || l[0].Pending || !l[1].Pending {
		t.Fatalf("a team admin's rules: %+v", l)
	}
	f.closed(f.sess(f.m3), proto.TypeSettings, proto.SettingsReq{Kind: proto.SettingAlertRules}.Marshal())
}

// TestDecoySettingSigners (P6-13, P6-14): a decoy mark needs two admins
// of the item's scope (a team admin is one); it must name the item's own
// scope; its sequence is per item.
func TestDecoySettingSigners(t *testing.T) {
	f := settingsFx(t)
	f.scopeAdmin(f.m2, "eng", true)
	f.publish()
	ver := f.putItem([16]byte{0xbe}, "ops", items.TierStandard)
	item := ver.Version.ItemID
	decoy := f.decoyAt(1, "ops", item, true)
	f.wantRefused(f.m2, decoy, proto.CodeNotAdmin) // an admin of another scope
	wrong := decoy
	wrong.Scope = "eng"
	f.wantRefused(f.m2, wrong, proto.CodeNotFound) // not that scope's item
	from := f.s.ChainLen()
	f.wantResult(f.m1, decoy, false, 1)
	f.wantResult(f.f1, decoy, true, 2)
	if l := f.settingsOf(f.f2, proto.SettingDecoy, "ops"); len(l) != 1 || l[0].Pending {
		t.Fatalf("applied decoy %+v", l)
	}
	// Its record is read by the team admins and the scope's admins only:
	// not by a plain member of the scope, nor by a member of another.
	var rec *chain.Record
	for _, r := range f.chainRecs(from) {
		if r.Kind == chain.KindSetting {
			rec = &r
		}
	}
	if rec == nil || rec.Scope != "ops" || rec.Item != item {
		t.Fatalf("decoy record %+v", rec)
	}
	f.addMember(f.m3, "m3", "eng")
	f.publish()
	f.s.mu.Lock()
	reads := []bool{f.s.canRead(kid(f.f2), *rec), f.s.canRead(kid(f.m1), *rec), f.s.canRead(kid(f.m2), *rec), f.s.canRead(kid(f.m3), *rec)}
	f.s.mu.Unlock()
	// m2 is an admin of eng, a plain member of ops.
	if !slices.Equal(reads, []bool{true, true, false, false}) {
		t.Fatalf("decoy record read by team admin, scope admin, member of the scope, member of another: %v", reads)
	}
	if l := f.settingsOf(f.m2, proto.SettingDecoy, "eng"); len(l) != 0 {
		t.Fatalf("eng's decoys %+v", l)
	}
	f.wantRefused(f.m1, decoy, proto.CodeRefused) // replayed
	// Another item's sequence starts at 1.
	other := f.putItem([16]byte{0xbf}, "ops", items.TierStandard)
	d2 := decoy
	d2.Item = other.Version.ItemID
	f.wantResult(f.m1, d2, false, 1)
}

// TestPendingSettingsBounded (T6-4): waiting decoy marks are capped per
// signer, per scope and in the team (the caps lowered here); the
// thresholds' one waiting change is outside them; a demotion drops the
// demoted admin's waiting marks at once, which frees their room.
func TestPendingSettingsBounded(t *testing.T) {
	if MaxPendingSettings != 1024 || MaxPendingSettingsPerScope != 64 || MaxPendingSettingsPerSigner != 8 {
		t.Fatal("the pinned caps changed")
	}
	a, b, c := maxPendingSettings, maxPendingSettingsPerScope, maxPendingSettingsPerSigner
	defer func() { maxPendingSettings, maxPendingSettingsPerScope, maxPendingSettingsPerSigner = a, b, c }()
	maxPendingSettings, maxPendingSettingsPerScope, maxPendingSettingsPerSigner = 5, 3, 2
	f := settingsFx(t)
	f.scopeAdmin(f.m2, "eng", true)
	f.publish()
	var ops, eng [][16]byte
	for i := range 5 {
		ops = append(ops, f.putItem([16]byte{0xa0, byte(i)}, "ops", items.TierStandard).Version.ItemID)
		eng = append(eng, f.putItem([16]byte{0xb0, byte(i)}, "eng", items.TierStandard).Version.ItemID)
	}
	full := func(id *identity.Identity, st proto.Setting, want string) {
		t.Helper()
		if perr := f.wantRefused(id, st, proto.CodeFull); !strings.Contains(perr.Msg, want) {
			t.Fatalf("refusal %q, want %q", perr.Msg, want)
		}
	}
	f.wantResult(f.m1, f.decoyAt(1, "ops", ops[0], true), false, 1)
	f.wantResult(f.m1, f.decoyAt(1, "ops", ops[1], true), false, 1)
	full(f.m1, f.decoyAt(1, "ops", ops[2], true), "you started") // per signer
	f.wantResult(f.f1, f.decoyAt(1, "ops", ops[2], true), false, 1)
	full(f.f2, f.decoyAt(1, "ops", ops[3], true), `in scope "ops"`) // per scope
	f.wantResult(f.m2, f.decoyAt(1, "eng", eng[0], true), false, 1)
	f.wantResult(f.f2, f.decoyAt(1, "eng", eng[1], true), false, 1)
	full(f.f1, f.decoyAt(1, "eng", eng[2], true), "in the team") // team-wide
	f.wantResult(f.f1, rulesAt(1, burst(10)), false, 1)          // the thresholds wait outside the caps
	pending := func() int {
		f.s.mu.Lock()
		defer f.s.mu.Unlock()
		return len(f.s.settingPend)
	}
	if n := pending(); n != 6 {
		t.Fatalf("%d pending", n)
	}
	// m1 demoted: its 2 waiting marks are dropped at once.
	f.scopeAdmin(f.m1, "ops", false)
	if n := pending(); n != 4 {
		t.Fatalf("%d pending after m1's demotion", n)
	}
	f.publish()
	f.wantResult(f.f2, f.decoyAt(1, "ops", ops[3], true), false, 1)
}

// TestSettingRefusedAlerted (T6-2): an eligible admin's refused setting
// (a loosening, or any other refusal) is alerted to the other team
// admins, with the signer as its subject: never to the signer, nor to a
// scope admin; it is sent in an alert batch, whose record no one reads;
// at most once per AlertCooldown per signer. A non-admin's refused post
// alerts no one.
func TestSettingRefusedAlerted(t *testing.T) {
	f := settingsFx(t)
	from := f.s.ChainLen()
	f.wantRefused(f.f1, rulesAt(1, burst(21)), proto.CodeNotImplemented)
	l := f.alertsOf(f.f2)
	if len(l) != 1 || l[0].Rule != proto.RuleSettingChanged || l[0].Subject != kid(f.f1) || l[0].Scope != "" ||
		!strings.HasPrefix(l[0].Note, "refused seq 1 alert thresholds (may be a race): ") || !strings.Contains(l[0].Note, "loosening") {
		t.Fatalf("f2's alerts %+v", l)
	}
	for _, id := range []*identity.Identity{f.f1, f.m1, f.m2} {
		if l := f.alertsOf(id); len(l) != 0 {
			t.Fatalf("alerted %x: %+v", kid(id), l)
		}
	}
	var rec *chain.Record
	for i, r := range f.chainRecs(from) {
		if r.Kind == chain.KindAlertBatch && from+uint64(i) == l[0].Chain {
			rec = &r
		}
		if r.Kind == chain.KindSetting || r.Kind == chain.KindAlert {
			t.Fatalf("a refused setting recorded as a %s: %+v", r.Kind, r)
		}
	}
	if rec == nil {
		t.Fatalf("no batch record %d", l[0].Chain)
	}
	f.s.mu.Lock()
	b, err := f.s.alertBatchOf(l[0].Chain)
	f.s.mu.Unlock()
	if err != nil || len(b.Alerts) != 1 || b.Alerts[0].Subject != kid(f.f1) {
		t.Fatalf("the refusal's batch %+v", rec)
	}
	f.publish()
	f.s.mu.Lock()
	reads := []bool{f.s.canRead(kid(f.f2), *rec), f.s.canRead(kid(f.f1), *rec), f.s.canRead(kid(f.m1), *rec)}
	f.s.mu.Unlock()
	if !slices.Equal(reads, []bool{false, false, false}) {
		t.Fatalf("the refusal's batch read by the other team admin, the signer, a scope admin: %v", reads)
	}
	// Within AlertCooldown, another refusal by f1 is counted, not sent.
	f.wantRefused(f.f1, rulesAt(1, burst(22)), proto.CodeNotImplemented)
	f.wantRefused(f.m1, rulesAt(1, burst(10)), proto.CodeNotAdmin) // not an admin: nothing
	if l := f.alertsOf(f.f2); len(l) != 1 {
		t.Fatalf("f2's alerts after more refusals: %+v", l)
	}
	if l := f.alertsOf(f.f1); len(l) != 0 {
		t.Fatalf("f1's alerts after a non-admin's refusal: %+v", l)
	}
	// A decoy mark of no such item (a name the signer chooses): refused,
	// not alerted. Another refusal by f2 (an unmark of an item not
	// marked): f1 is told, with the item's id in the note, no item.
	f.wantRefused(f.f2, f.decoyAt(1, "ops", [16]byte{0xee}, true), proto.CodeNotFound)
	if l := f.alertsOf(f.f1); len(l) != 0 {
		t.Fatalf("a decoy of no such item alerted: %+v", l)
	}
	item := f.putItem([16]byte{0xbe}, "ops", items.TierStandard).Version.ItemID
	f.wantRefused(f.f2, f.decoyAt(1, "ops", item, false), proto.CodeRefused) // changes nothing
	if l := f.alertsOf(f.f1); len(l) != 1 || l[0].Subject != kid(f.f2) || l[0].Item != ([16]byte{}) ||
		!strings.Contains(l[0].Note, fmt.Sprintf(`decoy unmark of item %x in scope "ops"`, item)) {
		t.Fatalf("f1's alerts %+v", l)
	}
	if l := f.alertsOf(f.m1); len(l) != 0 {
		t.Fatalf("the scope admin was alerted: %+v", l)
	}
}

// TestDecoyUnmarkAlerted (T6-3, Task 8): marking and unmarking a decoy
// take two admins of its scope, and each applied change is alerted to the
// admins of the item's scope and the team admins (the signers among them
// included), never to a member.
func TestDecoyUnmarkAlerted(t *testing.T) {
	f := settingsFx(t)
	item := f.putItem([16]byte{0xbe}, "ops", items.TierStandard).Version.ItemID
	f.wantResult(f.m1, f.decoyAt(1, "ops", item, true), false, 1)
	f.wantResult(f.f1, f.decoyAt(1, "ops", item, true), true, 2)
	unmark := f.decoyAt(2, "ops", item, false)
	f.wantResult(f.m1, unmark, false, 1)
	f.wantRefused(f.m2, unmark, proto.CodeNotAdmin) // a plain member of ops
	f.wantResult(f.f1, unmark, true, 2)
	for _, id := range []*identity.Identity{f.f1, f.f2, f.m1} {
		l := f.alertsOf(id)
		if len(l) != 2 || l[0].Note != `seq 1: decoy marked in scope "ops"` || l[1].Note != `seq 2: decoy unmarked in scope "ops"` {
			t.Fatalf("admin %x's alerts %+v", kid(id), l)
		}
		for _, a := range l {
			if a.Rule != proto.RuleSettingChanged || a.Item != item || a.Scope != "ops" || a.Subject != ([32]byte{}) {
				t.Fatalf("admin %x's alert %+v", kid(id), a)
			}
		}
	}
	if l := f.alertsOf(f.m2); len(l) != 0 {
		t.Fatalf("a member was alerted: %+v", l)
	}
}

// TestSettingRefusedNoFlood (N1): one admin's refused settings naming
// many items, existing or not, alert the other team admins at most once
// per AlertCooldown: the cooldown is keyed on the signer alone.
func TestSettingRefusedNoFlood(t *testing.T) {
	f := settingsFx(t)
	var real [][16]byte
	for i := range 10 {
		real = append(real, f.putItem([16]byte{0xc0, byte(i)}, "ops", items.TierStandard).Version.ItemID)
	}
	for i := range 50 {
		var item [16]byte
		if _, err := rand.Read(item[:]); err != nil {
			t.Fatal(err)
		}
		f.wantRefused(f.m1, f.decoyAt(1, "ops", item, true), proto.CodeNotFound)
		f.wantRefused(f.m1, f.decoyAt(1, "ops", real[i%len(real)], false), proto.CodeRefused) // changes nothing
	}
	if l := f.alertsOf(f.f1); len(l) != 1 || l[0].Subject != kid(f.m1) {
		t.Fatalf("alerts after 100 refusals in one window: %d %+v", len(l), l)
	}
	f.clk.Add(AlertCooldown)
	f.wantRefused(f.m1, f.decoyAt(1, "ops", real[0], false), proto.CodeRefused)
	if l := f.alertsOf(f.f1); len(l) != 2 || l[1].Suppressed == 0 {
		t.Fatalf("alerts in the next window: %+v", l)
	}
}
