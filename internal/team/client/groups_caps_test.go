package client

// Final review I-4: a malicious server cannot make a member's agent hold
// an unbounded list of group grant ids, nor make a key job fetch an
// unbounded number of grants.

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"coffer/internal/team/proto"
)

// endlessGroupGrants makes tp answer every GroupGrants with a page of n
// fresh ascending ids and More set.
func endlessGroupGrants(tp *tap, n int) {
	next := uint64(1)
	tp.setEdit(func(req, typ uint16, body []byte) (uint16, []byte) {
		if req != proto.TypeGroupGrants || typ != proto.Resp(proto.TypeGroupGrants) {
			return typ, body
		}
		l := proto.GroupGrantList{More: true}
		for range n {
			var id [16]byte
			id[0] = 0xff // above every real id of the test
			binary.BigEndian.PutUint64(id[8:], next)
			next++
			l.IDs = append(l.IDs, id)
		}
		return typ, l.Marshal()
	})
}

// TestGroupGrantIDsCapped (I-4): a server whose GroupGrants never ends
// gets at most maxGroupGrantIDs ids listed: the listing stops there,
// refused (ErrRefused, saying so), after a bounded number of pages; the
// member's cached group grant is kept (a listing cut short removes
// nothing).
func TestGroupGrantIDsCapped(t *testing.T) {
	old := maxGroupGrantIDs
	maxGroupGrantIDs = 10
	t.Cleanup(func() { maxGroupGrantIDs = old })
	tm, item := groupTeam(t, "m1", "m2")
	tm.groupJobs("m1")
	id := tm.groupGrant("m1", item, 0)
	tm.sync("m2")
	tm.use("m2", item, "s3cret")
	if !has(tm.idsOf("m2"), id) {
		t.Fatal("m2 does not hold the grant")
	}
	tp := tm.tap("m2")
	endlessGroupGrants(tp, 4)
	var ids [][16]byte
	var full bool
	var lerr error
	if err := tm.cl["m2"].do(ctx(t), func(s *session) error {
		ids, full, lerr = s.groupGrantIDs()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if full || len(ids) > 10 {
		t.Fatalf("listing: %d ids, full %v", len(ids), full)
	}
	if !errors.Is(lerr, ErrRefused) || !strings.Contains(lerr.Error(), "more than 10 group grants") {
		t.Fatalf("listing error: %v", lerr)
	}
	if n := tp.count(proto.TypeGroupGrants); n > 3 {
		t.Fatalf("%d GroupGrants pages for a cap of 10 ids", n)
	}
	tm.sync("m2")
	if !has(tm.idsOf("m2"), id) {
		t.Fatal("a listing cut short removed a cached grant")
	}
}

// TestRewrapCandidatesCapped (I-4): a key job fetches at most
// maxRewrapFetch grants: with more listed it is skipped, refused, before
// any key is made, and audited.
func TestRewrapCandidatesCapped(t *testing.T) {
	old := maxRewrapFetch
	maxRewrapFetch = 2
	t.Cleanup(func() { maxRewrapFetch = old })
	tm, item := groupTeam(t, "m1", "m2", "m3")
	tm.groupJobs("m1")
	for range 3 {
		tm.groupGrant("m2", item, 0)
	}
	tm.groupChange(true, nil, []string{"m3"})
	tm.sync("m1")
	tp := tm.tap("m1")
	r, err := tm.cl["m1"].GroupJobs(ctx(t))
	if err != nil || len(r.Keys) != 0 {
		t.Fatalf("key job over the cap: %+v %v", r, err)
	}
	if n := tp.count(proto.TypeGetGrant); n > 2 {
		t.Fatalf("%d grants fetched for a cap of 2", n)
	}
	if n := tp.count(proto.TypePutGroupKey); n != 0 {
		t.Fatalf("%d keys put", n)
	}
	found := false
	tm.mu.Lock()
	for _, e := range tm.events {
		if e.Kind == "team-group-key" && e.Decision == "refused" && strings.Contains(e.Detail, "more than 2 grants") {
			found = true
		}
	}
	tm.mu.Unlock()
	if !found {
		t.Fatal("the skipped key job was not audited")
	}
	maxRewrapFetch = old
	if r := tm.groupJobs("m1"); len(r.Keys) != 1 || r.Keys[0].Rewrapped != 3 {
		t.Fatalf("key job under the cap: %+v", r)
	}
}
