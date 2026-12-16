package client

import (
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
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
