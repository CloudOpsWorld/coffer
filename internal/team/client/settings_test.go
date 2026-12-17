package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// settingsConn counts a client's TypePostSetting frames and lets a test
// rewrite its TypeSettings answers.
type settingsConn struct {
	Conn
	posts *atomic.Int32
	edit  *func(l *proto.SettingList)
}

func (c *settingsConn) WriteFrame(typ uint16, b []byte) error {
	if typ == proto.TypePostSetting {
		c.posts.Add(1)
	}
	return c.Conn.WriteFrame(typ, b)
}

func (c *settingsConn) ReadFrame() (uint16, []byte, error) {
	typ, b, err := c.Conn.ReadFrame()
	if err == nil && typ == proto.Resp(proto.TypeSettings) && *c.edit != nil {
		if l, derr := proto.UnmarshalSettingList(b); derr == nil {
			(*c.edit)(&l)
			b = l.Marshal()
		}
	}
	return typ, b, err
}

func rulesSetting(seq uint64, n uint32) proto.Setting {
	rs := proto.DefaultRules()
	rs[0].N = n
	return proto.Setting{Kind: proto.SettingAlertRules, Seq: seq, Rules: rs}
}

// TestSettingsVerified (P6-14): a setting signed by two team admins comes
// back verified, pending with one; a stored entry whose second signature
// is by a non-admin comes back Unverified with the reason, and so does
// one for another team or with a bad signature. A different body at a
// waiting sequence is refused and not retried (F21).
func TestSettingsVerified(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	var posts atomic.Int32
	var edit func(l *proto.SettingList)
	tm.dial = func(ctx context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		c, err := Dial(ctx, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &settingsConn{Conn: c, posts: &posts, edit: &edit}, nil
	}
	alice, bob := tm.extra("alice", Anchor{}), tm.extra("bob", Anchor{})
	for _, c := range []*Client{alice, bob} {
		if _, err := c.Sync(ctx(t)); err != nil {
			t.Fatal(err)
		}
	}
	st := rulesSetting(1, 10)
	r, err := alice.SignSetting(ctx(t), st)
	if err != nil || r != (proto.SettingResult{Have: 1, Need: 2}) {
		t.Fatalf("first signature: %+v %v", r, err)
	}
	l, err := bob.Settings(ctx(t), proto.SettingAlertRules, "")
	if err != nil || len(l) != 1 || !l[0].Pending || l[0].Unverified || !slices.Equal(l[0].Signers, [][32]byte{tm.kid("alice")}) ||
		l[0].Setting.Rules[0].N != 10 || l[0].Setting.TeamID != tm.teamID {
		t.Fatalf("pending: %+v %v", l, err)
	}
	if r, err := bob.SignSetting(ctx(t), st); err != nil || !r.Applied {
		t.Fatalf("second signature: %+v %v", r, err)
	}
	l, err = alice.Settings(ctx(t), proto.SettingAlertRules, "")
	if err != nil || len(l) != 1 || l[0].Pending || l[0].Unverified || len(l[0].Signers) != 2 {
		t.Fatalf("applied: %+v %v", l, err)
	}

	// A different body at a waiting sequence: refused once, not retried.
	if _, err := bob.SignSetting(ctx(t), rulesSetting(2, 9)); err != nil {
		t.Fatal(err)
	}
	posts.Store(0)
	_, err = alice.SignSetting(ctx(t), rulesSetting(2, 8))
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "another change is waiting: see coffer team alerts rules") || posts.Load() != 1 {
		t.Fatalf("a different body: %v after %d posts", err, posts.Load())
	}

	// The server's answers rewritten: each comes back Unverified.
	for name, c := range map[string]struct {
		edit func(e *proto.SettingEntry)
		want string
	}{
		"second signature by a non-admin": {func(e *proto.SettingEntry) {
			e.Sigs = []wire.Signed{e.Sigs[0], wire.Sign(tm.ids["carol"].Sign, proto.DomainSetting, e.Body)}
			slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
		}, "not a team admin"},
		"one signature": {func(e *proto.SettingEntry) { e.Sigs = e.Sigs[:1] }, "2 signatures"},
		"bad signature": {func(e *proto.SettingEntry) { e.Sigs[1].Sig = slices.Clone(e.Sigs[1].Sig); e.Sigs[1].Sig[0] ^= 1 }, "signature"},
		"another team": {func(e *proto.SettingEntry) {
			s, _ := proto.UnmarshalSetting(e.Body)
			s.TeamID[0] ^= 1
			e.Body = s.Marshal()
		}, "another team"},
		"malformed body": {func(e *proto.SettingEntry) { e.Body = []byte("x") }, "malformed"},
	} {
		edit = func(l *proto.SettingList) {
			for i := range l.Entries {
				if !l.Entries[i].Pending {
					c.edit(&l.Entries[i])
				}
			}
		}
		l, err := alice.Settings(ctx(t), proto.SettingAlertRules, "")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var applied []VerifiedSetting
		for _, v := range l {
			if !v.Pending {
				applied = append(applied, v)
			}
		}
		if len(applied) != 1 || !applied[0].Unverified || !strings.Contains(applied[0].Reason, c.want) {
			t.Errorf("%s: %+v", name, applied)
		}
	}
	edit = nil

	// A decoy list of a scope is checked against that scope.
	if _, err := alice.Settings(ctx(t), proto.SettingDecoy, ""); err == nil {
		t.Error("decoys of no scope asked for")
	}
}

// appliedRules is c's applied thresholds setting (it must list one).
func appliedRules(t *testing.T, c *Client) VerifiedSetting {
	t.Helper()
	l, err := c.Settings(ctx(t), proto.SettingAlertRules, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range l {
		if !v.Pending {
			return v
		}
	}
	t.Fatalf("no applied setting in %+v", l)
	return VerifiedSetting{}
}

// TestSettingsSurviveTurnover (T6-1): a setting is judged at the log size
// it was signed at, so applied thresholds still verify after a signer is
// demoted, and after it is removed from the team; the remaining admins
// tighten them further. A signature by someone who was not an admin at
// that size, or a size past the verified log, does not verify.
func TestSettingsSurviveTurnover(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	tm.admit("carol", "ops")
	carol := tm.kid("carol")
	early := tm.cl["bob"].State().Seq // carol is no admin here
	tm.govern("alice", "bob", teamlog.KindTeamAdminAdd, func(h teamlog.Header) []byte {
		return teamlog.TeamAdminChange{Header: h, Key: carol}.Marshal()
	})
	st := rulesSetting(1, 10)
	if r, err := tm.cl["alice"].SignSetting(ctx(t), st); err != nil || r.Have != 1 {
		t.Fatalf("alice: %+v %v", r, err)
	}
	if r, err := tm.cl["bob"].SignSetting(ctx(t), st); err != nil || !r.Applied {
		t.Fatalf("bob: %+v %v", r, err)
	}
	alice := tm.kid("alice")
	tm.govern("bob", "carol", teamlog.KindTeamAdminRemove, func(h teamlog.Header) []byte {
		return teamlog.TeamAdminChange{Header: h, Key: alice}.Marshal()
	})
	if v := appliedRules(t, tm.cl["bob"]); v.Unverified || len(v.Signers) != 2 || v.Setting.LogSize == 0 {
		t.Fatalf("after alice's demotion: %+v", v)
	}
	delete(tm.cl, "alice") // removed: it can no longer sync
	tm.govern("bob", "carol", teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: alice}.Marshal()
	})
	if v := appliedRules(t, tm.cl["carol"]); v.Unverified || !slices.Contains(v.Signers, alice) {
		t.Fatalf("after alice's removal: %+v", v)
	}
	// Bob and carol tighten them further.
	next := rulesSetting(2, 9)
	if _, err := tm.cl["carol"].SignSetting(ctx(t), next); err != nil {
		t.Fatal(err)
	}
	if r, err := tm.cl["bob"].SignSetting(ctx(t), next); err != nil || !r.Applied {
		t.Fatalf("the next tightening: %+v %v", r, err)
	}
	if v := appliedRules(t, tm.cl["bob"]); v.Unverified || v.Setting.Seq != 2 || v.Setting.Rules[0].N != 9 {
		t.Fatalf("after the next tightening: %+v", v)
	}

	// A signature by carol at a size where she was no admin, and a size
	// past bob's verified log: each Unverified (not NoHistory).
	early2 := rulesSetting(3, 8)
	early2.TeamID, early2.LogSize = tm.teamID, early
	var edit func(l *proto.SettingList)
	tm.dial = func(c context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		cn, err := Dial(c, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		var posts atomic.Int32
		return &settingsConn{Conn: cn, posts: &posts, edit: &edit}, nil
	}
	bob := tm.extra("bob", Anchor{})
	if _, err := bob.Sync(ctx(t)); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		set  proto.Setting
		want string
	}{
		"not an admin at its size": {early2, "not a team admin at log size"},
		"past the verified log":    {func() proto.Setting { s := early2; s.LogSize = bob.State().Seq + 1; return s }(), "past this computer's verified log"},
	} {
		body := c.set.Marshal()
		edit = func(l *proto.SettingList) {
			l.Entries = []proto.SettingEntry{{Body: body, Sigs: sortedSigs(
				wire.Sign(tm.ids["bob"].Sign, proto.DomainSetting, body), wire.Sign(tm.ids["carol"].Sign, proto.DomainSetting, body))}}
		}
		if v := appliedRules(t, bob); !v.Unverified || v.NoHistory || !strings.Contains(v.Reason, c.want) {
			t.Errorf("%s: %+v", name, v)
		}
	}
	// N2: thresholds looser than the defaults, signed at a log size where
	// both signers were team admins (alice, since removed, and bob): a
	// dishonest server serving them to a client is refused (BelowFloor).
	loose := rulesSetting(3, 30)
	loose.TeamID, loose.LogSize = tm.teamID, early
	lb := loose.Marshal()
	edit = func(l *proto.SettingList) {
		l.Entries = []proto.SettingEntry{{Body: lb, Sigs: sortedSigs(
			wire.Sign(tm.ids["alice"].Sign, proto.DomainSetting, lb), wire.Sign(tm.ids["bob"].Sign, proto.DomainSetting, lb))}}
	}
	if v := appliedRules(t, bob); !v.Unverified || !v.BelowFloor || !strings.Contains(v.Reason, "request-burst is looser than its default") {
		t.Fatalf("looser than the defaults: %+v", v)
	}
	fine := loose
	fine.Rules = rulesSetting(3, 8).Rules
	fb := fine.Marshal()
	edit = func(l *proto.SettingList) {
		l.Entries = []proto.SettingEntry{{Body: fb, Sigs: sortedSigs(
			wire.Sign(tm.ids["alice"].Sign, proto.DomainSetting, fb), wire.Sign(tm.ids["bob"].Sign, proto.DomainSetting, fb))}}
	}
	if v := appliedRules(t, bob); v.Unverified {
		t.Fatalf("the same signers, stricter than the defaults: %+v", v)
	}
	edit = nil

	// The roles forgotten (a state loaded without its history): the
	// applied setting is Unverified only for that (NoHistory).
	bob.mu.Lock()
	bob.roles = teamlog.RoleHistory{}
	bob.mu.Unlock()
	if v := appliedRules(t, bob); !v.Unverified || !v.NoHistory || !strings.Contains(v.Reason, "not known on this computer") ||
		v.Setting.Seq != 2 {
		t.Fatalf("without the role history: %+v", v)
	}
}

func sortedSigs(sigs ...wire.Signed) []wire.Signed {
	slices.SortFunc(sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	return sigs
}

// TestDecoys (P6-13): two admins of ops mark an item a decoy; an admin's
// Decoys lists the mark verified and its ListItems shows the item with
// Decoy, while a member's Decoys is empty and its ListItems leaves the
// item out. A server whose decoy pages are out of order, or that says
// more follow after an empty page, is refused.
func TestDecoys(t *testing.T) {
	tm := newTeam(t)
	tm.scope("ops")
	carol := tm.admit("carol", "ops")
	var edit func(l *proto.SettingList)
	var posts atomic.Int32
	tm.dial = func(c context.Context, addr string, s crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		cn, err := Dial(c, addr, s, node, knock)
		if err != nil {
			return nil, err
		}
		return &settingsConn{Conn: cn, posts: &posts, edit: &edit}, nil
	}
	bait, other := tm.put(items.TierStandard, "bait"), tm.put(items.TierStandard, "real")
	alice, bob := tm.extra("alice", Anchor{}), tm.extra("bob", Anchor{})
	for _, c := range []*Client{alice, bob, carol} {
		if _, err := c.Sync(ctx(t)); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range [][16]byte{bait, other} {
		st := proto.Setting{Kind: proto.SettingDecoy, Seq: 1, Scope: "ops", Item: item, Decoy: true}
		if r, err := alice.SignSetting(ctx(t), st); err != nil || r.Have != 1 {
			t.Fatalf("alice: %+v %v", r, err)
		}
		st.LogSize = alice.State().Seq // as the second signer copies it
		if r, err := bob.SignSetting(ctx(t), st); err != nil || !r.Applied {
			t.Fatalf("bob: %+v %v", r, err)
		}
	}
	l, err := alice.Decoys(ctx(t), "ops")
	if err != nil || len(l) != 2 {
		t.Fatalf("decoys: %+v %v", l, err)
	}
	for _, v := range l {
		if v.Unverified || v.Pending || !v.Setting.Decoy || len(v.Signers) != 2 {
			t.Fatalf("decoy setting %+v", v)
		}
	}
	listed, err := alice.ListItems(ctx(t))
	if err != nil || len(listed) != 2 || !listed[0].Decoy || !listed[1].Decoy {
		t.Fatalf("admin's list: %+v %v", listed, err)
	}
	if l, err := carol.Decoys(ctx(t), "ops"); err != nil || len(l) != 0 {
		t.Fatalf("member's decoys: %+v %v", l, err)
	}
	if listed, err := carol.ListItems(ctx(t)); err != nil || len(listed) != 0 {
		t.Fatalf("member's list: %+v %v", listed, err)
	}
	for name, e := range map[string]func(l *proto.SettingList){
		"out of order":        func(l *proto.SettingList) { slices.Reverse(l.Entries) },
		"more after an empty": func(l *proto.SettingList) { l.More = true },
		"a repeated item":     func(l *proto.SettingList) { l.Entries = append(l.Entries, l.Entries[len(l.Entries)-1]) },
	} {
		edit = e
		if _, err := alice.Decoys(ctx(t), "ops"); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	edit = nil
}
