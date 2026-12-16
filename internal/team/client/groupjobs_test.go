package client

import (
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// setWrapBatch sets the wrap batch size for one test.
func setWrapBatch(t *testing.T, n int) {
	old := wrapBatch
	wrapBatch = n
	t.Cleanup(func() { wrapBatch = old })
}

// TestUseDuringRekey (-race): m3 is removed, and m1's re-key job is
// paused after the key and half the wraps; m2's Use meanwhile opens the
// grant through the old rekey. After the job finishes, m3 is added again,
// m1 wraps the key to it, and m3 opens the grant through the re-wraps.
func TestUseDuringRekey(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	id := tm.groupGrant("m1", item, 0)
	tm.groupChange(true, nil, []string{"m3"})
	if g, _ := tm.cl["m1"].State().Group(testGroup); g.Rekey != 1 {
		t.Fatalf("rekey after the removal: %d", g.Rekey)
	}
	setWrapBatch(t, 1)

	tp := tm.tap("m1")
	paused, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypePutGroupWraps {
			once.Do(func() {
				close(paused)
				<-resume
			})
		}
		return typ, body
	})
	type out struct {
		r   GroupJobResult
		err error
	}
	done := make(chan out, 1)
	go func() {
		r, err := tm.cl["m1"].GroupJobs(ctx(t))
		done <- out{r, err}
	}()
	<-paused
	if n := tp.count(proto.TypePutGroupWraps); n != 1 || tp.count(proto.TypePutRewraps) != 0 {
		t.Fatalf("paused after %d wrap batches", n)
	}
	if r := tm.sync("m2"); !has(r.Granted, id) && !has(tm.idsOf("m2"), id) {
		t.Fatalf("m2's sync during the re-key: %+v", r)
	}
	tm.use("m2", item, "s3cret")
	close(resume)
	o := <-done
	if o.err != nil || len(o.r.Keys) != 1 {
		t.Fatalf("m1's re-key: %+v %v", o.r, o.err)
	}
	if k := o.r.Keys[0]; k.Rekey != 1 || k.Wrapped != 2 || k.Rewrapped != 1 {
		t.Fatalf("m1's re-key: %+v", k)
	}
	if tp.count(proto.TypePutRewraps) != 1 {
		t.Fatalf("%d re-wrap uploads", tp.count(proto.TypePutRewraps))
	}
	// The re-wraps went before the final wrap batch.
	tp.mu.Lock()
	sent := slices.Clone(tp.sent)
	tp.mu.Unlock()
	if rw, last := slices.Index(sent, proto.TypePutRewraps), lastIndex(sent, proto.TypePutGroupWraps); rw < 0 || rw > last {
		t.Fatalf("frames in order %v", sent)
	}
	// The key completed: the latest is the new one.
	if k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 1 {
		t.Fatalf("group key after the re-key: %+v %v", k, err)
	}

	tp.setEdit(nil)
	tm.groupChange(true, []string{"m3"}, nil)
	r := tm.groupJobs("m1")
	if len(r.Wraps) != 1 || r.Wraps[0].Rekey != 1 || r.Wraps[0].Wrapped != 1 {
		t.Fatalf("m1's wrap job: %+v", r)
	}
	// m3 took the grant at the sync after it joined (govern syncs all).
	if tm.sync("m3"); !has(tm.idsOf("m3"), id) {
		t.Fatal("m3 does not hold the grant")
	}
	tm3 := tm.tap("m3")
	var rewraps int
	tm3.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypeGetGrant {
			if v, err := proto.UnmarshalGrantView(body); err == nil && v.RewrapRekey == 1 {
				rewraps = len(v.Rewraps)
			}
		}
		return typ, body
	})
	tm.use("m3", item, "s3cret")
	if rewraps != 1 {
		t.Fatalf("m3 opened with %d re-wraps", rewraps)
	}
}

func lastIndex(s []uint16, v uint16) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == v {
			return i
		}
	}
	return -1
}

func (tm *team) idsOf(name string) [][16]byte {
	var out [][16]byte
	for _, g := range tm.cl[name].Cache().List() {
		out = append(out, g.GrantID)
	}
	return out
}

// TestGroupJobsRefuseForeign: a job that does not match the verified
// state (a wrap job naming a non-member, a key job at another rekey) is
// skipped: nothing is posted.
func TestGroupJobsRefuseForeign(t *testing.T) {
	tm, _ := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	tp := tm.tap("m1")
	jobs := []proto.GroupJob{
		{Kind: proto.GroupJobWrap, Group: testGroup, Rekey: 0, From: proto.NoRekey, Missing: tm.kids("m3")},
		{Kind: proto.GroupJobKey, Group: testGroup, Rekey: 1, From: 0},
		{Kind: proto.GroupJobKey, Group: [16]byte{9}, Rekey: 0, From: proto.NoRekey},
	}
	for _, j := range jobs {
		tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
			if req == proto.TypeGroupJobs {
				return typ, proto.GroupJobList{Jobs: []proto.GroupJob{j}}.Marshal()
			}
			return typ, body
		})
		r, err := tm.cl["m1"].GroupJobs(ctx(t))
		if err != nil || len(r.Keys)+len(r.Wraps) != 0 {
			t.Fatalf("job %+v: %+v %v", j, r, err)
		}
	}
	for _, typ := range []uint16{proto.TypePutGroupKey, proto.TypePutGroupWraps, proto.TypePutRewraps, proto.TypeGetGroupKey} {
		if n := tp.count(typ); n != 0 {
			t.Fatalf("%d frames of type %d for foreign jobs", n, typ)
		}
	}
	if !tm.audited("team-group-key", "refused") {
		t.Fatal("the skipped jobs were not audited")
	}
}

// TestGroupJobsLockMidJob: a lock during the wrap batches of a re-key ends
// GroupJobs with ErrLocked; every seed the job opened went through
// wipeSeed, and each is zero.
func TestGroupJobsLockMidJob(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	tm.groupGrant("m1", item, 0)
	tm.groupChange(true, nil, []string{"m3"})
	setWrapBatch(t, 1)

	var mu sync.Mutex
	var wiped [][]byte
	opened := 0
	wipeSeed = func(b []byte) {
		mu.Lock()
		wiped = append(wiped, b)
		mu.Unlock()
		secmem.Wipe(b)
	}
	openWrap = func(k groupkey.Key, w groupkey.Wrap, me *identity.Identity) (*groupkey.Private, error) {
		p, err := groupkey.OpenWrap(k, w, me)
		if err == nil {
			mu.Lock()
			opened++
			mu.Unlock()
		}
		return p, err
	}
	newGroupKey = func(st *teamlog.State, group [16]byte, me *identity.Identity, rnd io.Reader) (wire.Signed, *groupkey.Private, error) {
		s, p, err := groupkey.New(st, group, me, rnd)
		if err == nil {
			mu.Lock()
			opened++
			mu.Unlock()
		}
		return s, p, err
	}
	t.Cleanup(func() { wipeSeed, openWrap, newGroupKey = secmem.Wipe, groupkey.OpenWrap, groupkey.New })

	tm.sync("m1")
	tp := tm.tap("m1")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypePutGroupWraps {
			tm.cl["m1"].Wipe()
		}
		return typ, body
	})
	_, err := tm.cl["m1"].GroupJobs(ctx(t))
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("group jobs locked mid-job: %v", err)
	}
	if tp.count(proto.TypePutGroupWraps) != 1 || tp.count(proto.TypePutRewraps) != 0 {
		t.Fatalf("frames after the lock: %d wrap batches, %d re-wraps", tp.count(proto.TypePutGroupWraps), tp.count(proto.TypePutRewraps))
	}
	mu.Lock()
	defer mu.Unlock()
	// From's seed, the new seed, and the generator's check of its own wrap.
	if opened != 3 || len(wiped) != opened {
		t.Fatalf("%d seeds opened, %d wiped through wipeSeed", opened, len(wiped))
	}
	for i, b := range wiped {
		if len(b) == 0 || !allZero(b) {
			t.Fatalf("wiped seed %d: %d bytes, zero %v", i, len(b), allZero(b))
		}
	}
}

// TestGroupWrapMismatchNamesWrapper (T7-3): a wrap that does not open for
// the member is refused with an error naming its wrapper and the key's
// generator, and no use is spent.
func TestGroupWrapMismatchNamesWrapper(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	tm.groupGrant("m1", item, 1)
	tm.sync("m2")
	openWrap = func(k groupkey.Key, w groupkey.Wrap, me *identity.Identity) (*groupkey.Private, error) {
		if p, err := groupkey.OpenWrap(k, w, me); err == nil {
			p.Wipe()
		}
		return nil, groupkey.ErrKeyMismatch
	}
	t.Cleanup(func() { openWrap = groupkey.OpenWrap })
	tp := tm.tap("m2")
	_, err := tm.cl["m2"].Use(ctx(t), item)
	if !errors.Is(err, groupkey.ErrKeyMismatch) || !strings.Contains(err.Error(), `made by "m1", the key by "m1"`) {
		t.Fatalf("use with a bad wrap: %v", err)
	}
	if tp.count(proto.TypeFetchW) != 0 {
		t.Fatal("W was fetched (a use spent) for a key that does not open")
	}
	openWrap = groupkey.OpenWrap
	tm.use("m2", item, "s3cret") // the one use is still there
}

// TestGroupJobsReplayStored: a wrap or re-wrap upload the server answers
// with CodeConflict (stored already, a replay) counts as done.
func TestGroupJobsReplayStored(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	tm.groupGrant("m1", item, 0)
	tm.groupChange(true, nil, []string{"m3"})
	tm.sync("m1")
	tp := tm.tap("m1")
	conflict := proto.Error{Code: proto.CodeConflict, Msg: "stored already"}.Marshal()
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req == proto.TypePutGroupWraps || req == proto.TypePutRewraps {
			return proto.TypeError, conflict
		}
		return typ, body
	})
	r, err := tm.cl["m1"].GroupJobs(ctx(t))
	if err != nil || len(r.Keys) != 1 || r.Keys[0].Wrapped != 2 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("a job whose uploads were replays: %+v %v", r, err)
	}
	if tm.audited("team-group-key", "refused") {
		t.Fatal("a replay was audited as a refusal")
	}
}

// TestGeneratorLeftPinned (T8-1): m1 made the group's key at rekey 0 and
// wrapped it to m2; a grant is approved at rekey 0; m1 leaves (rekey 1).
// m2 still opens the grant at rekey 0 (the key and wrap of a member who
// left, accepted because the grant pins the key's hash), then m2's key
// job opens rekey 0 the same way, re-wraps the grant and completes; m3
// opens it through the re-wraps.
func TestGeneratorLeftPinned(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	id := tm.groupGrant("m2", item, 0)
	tm.groupChange(true, nil, []string{"m1"})
	tm.sync("m2")
	tp := tm.tap("m2")
	tm.use("m2", item, "s3cret")
	if tp.count(proto.TypeFetchW) != 1 {
		t.Fatalf("%d FetchW", tp.count(proto.TypeFetchW))
	}
	r := tm.groupJobs("m2")
	if len(r.Keys) != 1 || r.Keys[0].Rekey != 1 || r.Keys[0].Wrapped != 2 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m2's re-key after the generator left: %+v", r)
	}
	if k, err := tm.cl["alice"].GroupKey(ctx(t), testGroup); err != nil || k.Rekey != 1 || k.Generator != tm.kid("m2") {
		t.Fatalf("group key: %+v %v", k, err)
	}
	if tm.sync("m3"); !has(tm.idsOf("m3"), id) {
		t.Fatal("m3 does not hold the grant")
	}
	tm.use("m3", item, "s3cret")
}

// TestPinnedKeyNotPinnedRefused (T8-1): after the generator left the
// team (no key left to check its signature with), a key at the old re-key
// count whose hash no grant pins (the server changed it) is refused, by
// Use (no W fetched) and by the key job (no key made); unchanged, it is
// accepted on its pinned hash alone.
func TestPinnedKeyNotPinnedRefused(t *testing.T) {
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	tm.groupGrant("m2", item, 0)
	tm.groupChange(true, nil, []string{"m1"})
	delete(tm.cl, "m1")
	tm.govern("alice", "bob", teamlog.KindMemberRemove, func(h teamlog.Header) []byte {
		return teamlog.MemberRemove{Header: h, Key: tm.kid("m1"), Scope: "ops"}.Marshal()
	})
	tm.sync("m2")
	if _, ok := tm.cl["m2"].State().Members[tm.kid("m1")]; ok {
		t.Fatal("m1 is still in the team")
	}
	tp := tm.tap("m2")
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req != proto.TypeGetGroupKey || typ != proto.Resp(proto.TypeGetGroupKey) {
			return typ, body
		}
		v, err := proto.UnmarshalGroupKeyView(body)
		if err != nil {
			return typ, body
		}
		sk, err := wire.UnmarshalSigned(v.Key)
		if err != nil {
			return typ, body
		}
		sk.Body = append([]byte{}, sk.Body...)
		sk.Body[60] ^= 1 // in the public key
		v.Key = sk.Marshal()
		return typ, v.Marshal()
	})
	if _, err := tm.cl["m2"].Use(ctx(t), item); !errors.Is(err, ErrGroupKeyPending) {
		t.Fatalf("use with an unpinned old key: %v", err)
	}
	if tp.count(proto.TypeFetchW) != 0 {
		t.Fatal("W fetched with an unpinned key")
	}
	r, err := tm.cl["m2"].GroupJobs(ctx(t))
	if err != nil || len(r.Keys) != 0 || tp.count(proto.TypePutGroupKey) != 0 {
		t.Fatalf("key job with an unpinned From key: %+v %v (%d keys put)", r, err, tp.count(proto.TypePutGroupKey))
	}
	if !tm.audited("team-group-key", "refused") {
		t.Fatal("the refusal was not audited")
	}
	tp.setEdit(nil)
	tm.use("m2", item, "s3cret")
}

// TestRewrapGrace (T8-2): a key job re-wraps a grant that expired less
// than 10 minutes ago by its own clock (the server's may be behind), and
// not one expired longer ago; the server's refusal of a grace grant's
// re-wraps (expired there too) is no error.
func TestRewrapGrace(t *testing.T) {
	for _, tc := range []struct {
		name      string
		skew      time.Duration
		refuse    bool
		rewrapped int
		puts      int
	}{
		{"5m past expiry", time.Hour + 5*time.Minute, false, 1, 1},
		{"15m past expiry", time.Hour + 15*time.Minute, false, 0, 0},
		{"5m past, refused by the server", time.Hour + 5*time.Minute, true, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm, item := groupTeam(t, "m1", "m2", "m3")
			tm.groupJobs("m1")
			tm.groupGrant("m2", item, 0)
			tm.groupChange(true, nil, []string{"m3"})
			tm.sync("m1")
			c := tm.cl["m1"]
			c.cfg.Now = func() time.Time { return tm.f.Clock.Now().Add(tc.skew) }
			tp := tm.tap("m1")
			if tc.refuse {
				refused := proto.Error{Code: proto.CodeRefused, Msg: "expired"}.Marshal()
				tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
					if req == proto.TypePutRewraps {
						return proto.TypeError, refused
					}
					return typ, body
				})
			}
			r, err := c.GroupJobs(ctx(t))
			if err != nil || len(r.Keys) != 1 || r.Keys[0].Rewrapped != tc.rewrapped {
				t.Fatalf("key job: %+v %v", r, err)
			}
			if n := tp.count(proto.TypePutRewraps); n != tc.puts {
				t.Fatalf("%d re-wrap uploads, want %d", n, tc.puts)
			}
		})
	}
}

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

// rekeyChain: m1 makes key 0, a grant (uses) is approved at rekey 0 for
// m2's request, m3 leaves (rekey 1) and m1 makes key 1, re-wrapping the
// grant (with forge, garbage shares); then m1 leaves (rekey 2). With
// beforeRemoval, m2 uses the grant at rekey 0 first.
func rekeyChain(t *testing.T, uses uint32, forge, beforeRemoval bool) (*team, [16]byte, [16]byte) {
	t.Helper()
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	id := tm.groupGrant("m2", item, uses)
	tm.sync("m2")
	if beforeRemoval {
		tm.use("m2", item, "s3cret")
	}
	tm.groupChange(true, nil, []string{"m3"})
	if forge {
		forgeRewraps(t)
	}
	if r := tm.groupJobs("m1"); len(r.Keys) != 1 || r.Keys[0].Rekey != 1 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m1's re-key: %+v", r)
	}
	newRewraps = items.NewRewraps
	tm.groupChange(true, nil, []string{"m1"})
	return tm, item, id
}

// TestRewrapChainGeneratorLeft (T8-3): m1 made key 1 and re-wrapped the
// grant to it, then left the group. m2 uses the grant through m1's
// re-wraps (accepted without m1 a member, the key trusted on the name the
// re-wraps give it, checked by the open), then m2's key job checks the
// cached W, re-wraps from m1's re-wraps to rekey 2 with no W fetched, and
// m3, added back, uses it through m2's re-wraps.
func TestRewrapChainGeneratorLeft(t *testing.T) {
	tm, item, id := rekeyChain(t, 0, false, false)
	tm.sync("m2")
	tm.use("m2", item, "s3cret")
	tp := tm.tap("m2")
	r := tm.groupJobs("m2")
	if len(r.Keys) != 1 || r.Keys[0].Rekey != 2 || r.Keys[0].Wrapped != 1 || r.Keys[0].Rewrapped != 1 {
		t.Fatalf("m2's re-key from m1's re-wraps: %+v", r)
	}
	if n := tp.count(proto.TypeFetchW); n != 0 {
		t.Fatalf("the key job fetched W %d times", n)
	}
	tm.groupChange(true, []string{"m3"}, nil)
	if r := tm.groupJobs("m2"); len(r.Wraps) != 1 || r.Wraps[0].Rekey != 2 {
		t.Fatalf("m2's wrap job: %+v", r)
	}
	if tm.sync("m3"); !has(tm.idsOf("m3"), id) {
		t.Fatal("m3 does not hold the grant")
	}
	tm.use("m3", item, "s3cret")
}

// TestForgedRewrapLimited (T8-3): m1 re-wraps a limited grant with
// garbage shares at rekey 1 and leaves. m2's use through them is refused
// as corrupt shares naming m1 as re-wrapper and as the key's generator;
// m2's key job, holding no cached W for a limited grant, re-wraps them
// onward unchecked (no W fetched); the next use is refused again, naming
// the re-wrapper and generator of rekey 2 (m2: one hop of provenance).
func TestForgedRewrapLimited(t *testing.T) {
	tm, item, _ := rekeyChain(t, 5, true, false)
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
	tm, _, id := rekeyChain(t, 0, true, true)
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
