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

	"coffer/internal/team/proto"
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
