package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"coffer/internal/crypto/xwing"
	"coffer/internal/team/chain"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/store"
	"coffer/internal/team/wire"
)

// SetEpochForTest makes epoch the current share epoch of version v of
// item for the rest of the test, as currentEpoch sees it (approvals and
// pending grants), without running a re-share.
func SetEpochForTest(t testing.TB, item [16]byte, v uint64, epoch uint32) {
	t.Helper()
	epochHook = func(i [16]byte, vv uint64) (uint32, bool) {
		if i == item && vv == v {
			return epoch, true
		}
		return 0, false
	}
	t.Cleanup(func() { epochHook = nil })
}

// SetStoreFailForTest sets storeFail (nil clears it) for s's requests,
// cleared again when the test ends: the server's tests in package
// server_test (real clients on loopback) inject a crash with it. It takes
// s.mu, which every request holds while it reads storeFail, so a request
// served on another goroutine sees the change in order (-race).
func SetStoreFailForTest(t testing.TB, s *Server, f func(op string) bool) {
	t.Helper()
	s.mu.Lock()
	storeFail = f
	s.mu.Unlock()
	t.Cleanup(func() {
		s.mu.Lock()
		storeFail = nil
		s.mu.Unlock()
	})
}

// PutGroupKeyForTest installs a key record of group at rekey in s's store
// and returns its key, for tests that need no real re-key (Task 7 runs
// those). A key stored there already is kept, and completed when complete
// is set; otherwise a fresh X-Wing key is stored, its Generator the group's
// first member in s's state, completed when complete is set. The record's
// signature is by a throwaway key: the server reads the record, it does
// not verify its signer (clients do, groupkey.VerifyKey).
func PutGroupKeyForTest(t testing.TB, s *Server, group [16]byte, rekey uint32, complete bool) groupkey.Key {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, err := s.st.GroupKey(group, rekey)
	if err != nil {
		members := s.cur.GroupMembers(group)
		if len(members) == 0 {
			t.Fatalf("group %x: no live group with members", group[:4])
		}
		seed := make([]byte, xwing.SeedSize)
		rand.Read(seed)
		xk, err := xwing.NewKeyFromSeed(seed)
		if err != nil {
			t.Fatal(err)
		}
		k := groupkey.Key{TeamID: s.cur.TeamID, GroupID: group, Rekey: rekey, Class: groupkey.ClassMember, Public: xk.Public(), Generator: members[0]}
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		rec = store.GroupKeyRec{Rekey: rekey, KeyHash: k.Hash(), Signed: wire.Sign(priv, groupkey.DomainKey, k.Marshal()).Marshal(),
			Generator: members[0], Started: s.now().Unix()}
		if err := s.st.PutGroupKey(group, rec); err != nil {
			t.Fatal(err)
		}
	}
	if complete {
		if err := s.st.CompleteGroupKey(group, rekey); err != nil {
			t.Fatal(err)
		}
	}
	sk, err := wire.UnmarshalSigned(rec.Signed)
	if err != nil {
		t.Fatal(err)
	}
	k, err := groupkey.UnmarshalKey(sk.Body)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// AppendChainForTest appends r to s's chain, in the store, in
// s.chainLeaves and in the chain's index under s.mu, and returns its index
// (F11). Unlike record it keeps r.Time and has no failure hook; the
// production paths use record.
func (s *Server) AppendChainForTest(r chain.Record) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := r.Marshal()
	i, err := s.st.AppendChain(rec)
	if err != nil {
		panic(err)
	}
	s.chainLeaves = append(s.chainLeaves, chain.LeafHash(rec))
	s.chainTree.Append(s.chainLeaves[i])
	s.chainIdx.add(i, r, false)
	return i
}

// FlushAlertsForTest writes alert batches now, out of their schedule,
// until no alert waits, and sends the alerts they hold (alertBatch): the
// tests of what an alert says read it so, after the action; the batch
// tests use Tick and the schedule.
func (s *Server) FlushAlertsForTest() {
	s.mu.Lock()
	for s.cur != nil && len(s.alertQueue)+len(s.decoyQueue) > 0 {
		s.alertBatch()
	}
	post := s.post
	s.post = nil
	s.mu.Unlock()
	runPost(post)
}
