package client

// Tests that play a member re-wrapping wrong shares (T8-3), with
// items.SealRewrap.

import (
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"

	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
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

// TestForgedRewrapLimited (T8-3): m1 re-wraps a limited grant with
// garbage shares at rekey 1 and leaves. m2's use through them is refused
// as corrupt shares naming m1 as re-wrapper and as the key's generator;
// m2's key job, holding no cached W for a limited grant, re-wraps them
// onward unchecked (no W fetched); the next use is refused again, naming
// the re-wrapper and generator of rekey 2 (m2: one hop of provenance).
func TestForgedRewrapLimited(t *testing.T) {
	tm, item, _ := rekeyChain(t, 5, forgeRewraps, false)
	tm.sync("m2")
	_, err := tm.cl["m2"].Use(ctx(t), item)
	if !errors.Is(err, ErrSharesCorrupt) || !strings.Contains(err.Error(), `re-wrapped to the group key at rekey 1 by "m1" (the key made by "m1")`) {
		t.Fatalf("use of forged re-wraps: %v", err)
	}
	tp := tm.tap("m2")
	r := tm.groupJobs("m2")
	if len(r.Keys) != 1 || r.Keys[0].Rekey != 2 || r.Keys[0].Rewrapped != 1 || tp.count(proto.TypeFetchW) != 0 {
		t.Fatalf("m2's unchecked re-key: %+v (%d FetchW)", r, tp.count(proto.TypeFetchW))
	}
	_, err = tm.cl["m2"].Use(ctx(t), item)
	if !errors.Is(err, ErrSharesCorrupt) || !strings.Contains(err.Error(), `re-wrapped to the group key at rekey 2 by "m2" (the key made by "m2")`) {
		t.Fatalf("use after the onward re-wrap: %v", err)
	}
}

// TestForgedRewrapCachedRefused (T8-3): m2 used an unlimited grant (its
// W cached); m1 re-wraps it with garbage shares at rekey 1 and leaves.
// m2's key job checks the re-wrapped shares against the cached W and
// refuses before anything is sent: no W fetched, no key, no re-wrap,
// audited naming m1 as re-wrapper and generator.
func TestForgedRewrapCachedRefused(t *testing.T) {
	tm, _, id := rekeyChain(t, 0, forgeRewraps, true)
	tm.sync("m2")
	if !tm.cl["m2"].cfg.Cache.Cached(id) {
		t.Fatal("m2 holds no cached parts")
	}
	tp := tm.tap("m2")
	r, err := tm.cl["m2"].GroupJobs(ctx(t))
	if err != nil || len(r.Keys) != 0 {
		t.Fatalf("m2's key job over forged re-wraps: %+v %v", r, err)
	}
	for _, typ := range []uint16{proto.TypeFetchW, proto.TypePutGroupKey, proto.TypePutGroupWraps, proto.TypePutRewraps} {
		if n := tp.count(typ); n != 0 {
			t.Fatalf("%d frames of type %d", n, typ)
		}
	}
	tm.mu.Lock()
	defer tm.mu.Unlock()
	found := false
	for _, e := range tm.events {
		if e.Kind == "team-group-key" && e.Decision == "refused" &&
			strings.Contains(e.Detail, `re-wrapped to the group key at rekey 1 by "m1" (the key made by "m1") do not open the version`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no refusal naming m1: %+v", tm.events)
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
