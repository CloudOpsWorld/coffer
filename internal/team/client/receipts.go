package client

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
)

// Receipt is this member's note of a chain record the server said it
// wrote for one of its actions (P6-6): its own audit event (KindEvent,
// PostAudit) or a version it fetched (KindVersion, GetVersion). Sync
// checks each one against the co-signed chain until it is confirmed or
// reported missing. Made is this computer's clock at the action, in Unix
// seconds. Scope is a version's scope as its signed version gives it
// (never the server's unsigned metadata): only it decides that the member
// left the scope (F27). It is "" for an event, for a version this member
// wrote (the server shows an author its version's record whatever its
// scopes, canRead's actor rule) and when not known; such a receipt is
// never dropped for a scope. Fails counts the checks of it that failed
// (failedCheck); it is persisted with the receipt, so a server that fails
// every check cannot outlast it by a lock and an unlock.
//
// A receipt is identified by its fields but Fails (id).
type Receipt struct {
	Index  uint64
	Kind   chain.Kind
	Digest [32]byte
	Item   [16]byte
	V      uint64
	Made   int64
	Scope  string
	Fails  uint8
}

// id is r without its failure count: what identifies it.
func (r Receipt) id() Receipt { r.Fails = 0; return r }

// MaxReceipts caps the receipts kept: past it the oldest is dropped, and
// the first drop is reported (an Event, once per client).
const MaxReceipts = 4096

// ReceiptGrace is how long a record may stay out of every co-signed head
// the client accepts before it is reported missing.
const ReceiptGrace = 15 * time.Minute

// maxCheckFailures is how many checks of a covered receipt may fail (the
// server refused ChainProofs with CodeInternal or CodeUnavailable, or the
// connection broke) before, once past ReceiptGrace, it is reported
// missing: a server cannot keep a record unchecked for ever by failing.
// The count is kept in the receipt, across locks.
const maxCheckFailures = 3

// maxPathBytes is the server's bound on one encoded Merkle path (its count
// and 64 hashes), as it budgets a ChainProofs answer.
const maxPathBytes = 4 + 64*32

// receiptBatch is how many indices one ChainProofs request asks for: as
// many of the largest records, each with a full-depth proof, as the
// server's answer budget always holds (F27). The server never leaves one
// of them out for its budget, so a covered index left out of the answer
// is one the server does not show (at most proto.MaxProofIndices).
const receiptBatch = min(proto.MaxProofIndices, (proto.MaxFrame-maxPathBytes-4)/(8+4+chain.MaxRecord+maxPathBytes))

// Receipts returns the receipts not yet confirmed or reported, oldest
// first.
func (c *Client) Receipts() []Receipt {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.receipts)
}

// SetReceipts replaces the receipts (those persisted before), keeping the
// newest MaxReceipts.
func (c *Client) SetReceipts(rs []Receipt) {
	c.mu.Lock()
	c.receipts = slices.Clone(rs)
	report := c.capReceiptsLocked()
	c.mu.Unlock()
	report()
}

// addReceipt notes the record of an action. A version is noted once per
// (item, version): not again while its receipt waits, nor once it was
// confirmed at the same index.
func (c *Client) addReceipt(r Receipt) {
	c.mu.Lock()
	if r.Kind == chain.KindVersion {
		if i, ok := c.seenV[verKey(r.Item, r.V)]; ok && i == r.Index {
			c.mu.Unlock()
			return
		}
		for _, x := range c.receipts {
			if x.Kind == chain.KindVersion && x.Item == r.Item && x.V == r.V && x.Index == r.Index {
				c.mu.Unlock()
				return
			}
		}
	}
	c.receipts = append(c.receipts, r)
	report := c.capReceiptsLocked()
	c.mu.Unlock()
	report()
}

// capReceiptsLocked drops the oldest receipts past MaxReceipts; the
// returned func reports the first drop (call it without c.mu).
func (c *Client) capReceiptsLocked() func() {
	n := len(c.receipts) - MaxReceipts
	if n <= 0 {
		return func() {}
	}
	c.receipts = slices.Delete(c.receipts, 0, n)
	if c.receiptsDropped {
		return func() {}
	}
	c.receiptsDropped = true
	return func() {
		c.audit(Event{Kind: "team-sync", Decision: "receipts-dropped",
			Detail: fmt.Sprintf("more than %d chain records of this member's actions wait to be checked: the oldest are no longer checked", MaxReceipts)})
	}
}

// ForgetReceipts drops the receipts of done (by id: a receipt added
// meanwhile stays). The agent calls it with SyncResult.Missing once it
// has audited them: until then a missing receipt stays listed, persisted,
// and is reported again by the next Sync.
func (c *Client) ForgetReceipts(done []Receipt) {
	if len(done) == 0 {
		return
	}
	gone := make(map[Receipt]bool, len(done))
	for _, r := range done {
		gone[r.id()] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receipts = slices.DeleteFunc(c.receipts, func(r Receipt) bool { return gone[r.id()] })
}

// failedCheck counts a failed check of the covered receipt r in the listed
// receipt (persisted with it); it returns the receipt as counted and
// whether it is now missing (maxCheckFailures failures and past the
// grace).
func (c *Client) failedCheck(r Receipt, now time.Time) (Receipt, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.receipts {
		if c.receipts[i].id() == r.id() {
			if c.receipts[i].Fails < 255 {
				c.receipts[i].Fails++
			}
			r = c.receipts[i]
			break
		}
	}
	return r, int(r.Fails) >= maxCheckFailures && pastGrace(r, now)
}

// pastGrace reports whether r was made more than ReceiptGrace before now.
func pastGrace(r Receipt, now time.Time) bool {
	return now.Sub(time.Unix(r.Made, 0)) > ReceiptGrace
}

// readsScope reports whether me may read the version records of scope on
// st, as the server's read rule does (a team admin, an admin of the scope
// or a member of it).
func readsScope(st *teamlog.State, me [32]byte, scope string) bool {
	if st == nil {
		return false
	}
	if st.TeamAdmins[me] || st.Scopes[scope][me] {
		return true
	}
	m, ok := st.Members[me]
	return ok && slices.Contains(m.Scopes, scope)
}

// dropReceiptsLeft drops the version receipts of the scopes this member
// may no longer read on st, the verified state (F27): the server no longer
// shows their records, which is not a missing record. The scope is the
// receipt's own, from the signed version; a receipt without one is kept.
func (c *Client) dropReceiptsLeft(st *teamlog.State) {
	me := c.cfg.Keys.KeyID()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receipts = slices.DeleteFunc(c.receipts, func(r Receipt) bool {
		return r.Kind == chain.KindVersion && r.Scope != "" && !readsScope(st, me, r.Scope)
	})
}

// logChainRef is the reference to the team's log chain in h (zero, so
// covering nothing, when h carries none).
func logChainRef(h teamlog.TreeHead, team [16]byte) chain.Ref {
	id := chain.LogChainID(team)
	for _, r := range h.Chains {
		if r.Shard == id {
			return r
		}
	}
	return chain.Ref{Shard: id}
}

// checkReceipts checks the receipts against ref, the log chain in a head
// just accepted as fresh: those below ref.Size are asked for (ChainProofs,
// receiptBatch indices per call). A receipt is confirmed when the server
// answers its index with a record that decodes, matches it (kind, digest,
// and this member as Actor for an event, item and version for a version)
// and whose inclusion proof verifies against ref.Root. It is missing when
// its index is answered otherwise or left out (F27), and when ref does not
// cover it more than ReceiptGrace after Made.
//
// Confirmed receipts leave the list here, even if a later step of the
// Sync fails: the record is proven in a co-signed head this client
// verified, so it stays proven whatever happens next, and checking it
// again would only repeat the proof. The missing ones are returned and
// stay listed until the agent has audited them (ForgetReceipts), so none
// is lost to a failed sync or a failed audit.
//
// A connection failure, or a refusal an honest server can give
// (CodeInternal, CodeUnavailable), stops the checks and is returned with
// what was found so far: the receipts not covered past the grace are
// still missing, and each covered one left unchecked counts a failure
// (failedCheck), missing at maxCheckFailures once past the grace. A ctx
// error is not the server's: it stops the checks with no failure counted
// and no error. Any other refusal or a malformed answer counts that
// batch's receipts missing.
func (c *Client) checkReceipts(ctx context.Context, s *session, ref chain.Ref, now time.Time) (confirmed int, missing []Receipt, err error) {
	me := c.cfg.Keys.KeyID()
	byIndex := map[uint64][]Receipt{}
	var indices []uint64
	for _, r := range c.Receipts() {
		switch {
		case r.Index < ref.Size:
			if _, ok := byIndex[r.Index]; !ok {
				indices = append(indices, r.Index)
			}
			byIndex[r.Index] = append(byIndex[r.Index], r)
		case pastGrace(r, now):
			missing = append(missing, r)
		}
	}
	slices.Sort(indices)
	var done []Receipt
	for k := 0; k < len(indices); k += receiptBatch {
		batch := indices[k:min(k+receiptBatch, len(indices))]
		if ctx.Err() != nil {
			c.confirmReceipts(done)
			return len(done), missing, nil
		}
		served, berr := c.chainProofs(s, ref, batch)
		if errors.Is(berr, ErrLocked) {
			return 0, nil, berr
		}
		if berr != nil && ctx.Err() != nil { // cancelled meanwhile: offline
			c.confirmReceipts(done)
			return len(done), missing, nil
		}
		if berr != nil {
			for _, i := range indices[k:] {
				for _, r := range byIndex[i] {
					if r, gone := c.failedCheck(r, now); gone {
						missing = append(missing, r)
					}
				}
			}
			c.confirmReceipts(done)
			return len(done), missing, berr
		}
		for _, i := range batch {
			l, ok := served[i]
			var rec chain.Record
			ok = ok && merkle.VerifyInclusion(i, ref.Size, chain.LeafHash(l.Leaf), l.Proof, ref.Root) == nil
			if ok {
				var derr error
				rec, derr = chain.Unmarshal(l.Leaf)
				ok = derr == nil
			}
			for _, r := range byIndex[i] {
				if ok && receiptMatches(rec, r, me) {
					done = append(done, r)
				} else {
					missing = append(missing, r)
				}
			}
		}
	}
	c.confirmReceipts(done)
	return len(done), missing, nil
}

// confirmReceipts drops the confirmed receipts, noting each version's
// index so that fetching it again adds no receipt (once per item
// version).
func (c *Client) confirmReceipts(done []Receipt) {
	c.ForgetReceipts(done)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range done {
		if r.Kind != chain.KindVersion {
			continue
		}
		if len(c.seenV) >= MaxReceipts {
			clear(c.seenV)
		}
		c.seenV[verKey(r.Item, r.V)] = r.Index
	}
}

// chainProofs asks for the records at batch (ascending) of the chain at
// ref. It returns the records served by index; nil (every one missing)
// for a malformed answer, one with an index not asked for or out of
// order, or a refusal an honest server does not give; an error for a
// connection failure and for CodeInternal and CodeUnavailable.
func (c *Client) chainProofs(s *session, ref chain.Ref, batch []uint64) (map[uint64]proto.ChainLeaf, error) {
	b, err := s.call(proto.TypeChainProofs, proto.ChainProofsReq{Shard: ref.Shard, Size: ref.Size, Indices: batch}.Marshal())
	if err != nil {
		var se *ServerError
		if errors.As(err, &se) && se.E.Code != proto.CodeInternal && se.E.Code != proto.CodeUnavailable {
			return nil, nil
		}
		return nil, err
	}
	pr, err := proto.UnmarshalChainProofs(b)
	if err != nil {
		return nil, nil
	}
	served := make(map[uint64]proto.ChainLeaf, len(pr.Records))
	j := 0
	for _, l := range pr.Records {
		for j < len(batch) && batch[j] < l.Index {
			j++
		}
		if j == len(batch) || batch[j] != l.Index {
			return nil, nil // not asked for, repeated or out of order
		}
		served[l.Index] = l
		j++
	}
	return served, nil
}

// receiptMatches reports whether rec is the record r notes.
func receiptMatches(rec chain.Record, r Receipt, me [32]byte) bool {
	if rec.Kind != r.Kind || rec.Digest != r.Digest {
		return false
	}
	switch r.Kind {
	case chain.KindEvent:
		return rec.Actor == me
	case chain.KindVersion:
		return rec.Item == r.Item && rec.V == r.V
	}
	return false
}

// memberChanges says what one log entry (old to ns) changed of me's scope
// memberships, group memberships and admin roles, one line each, sorted
// (e.g. "added to group ops/oncall").
func memberChanges(old, ns *teamlog.State, me [32]byte) (lines []string) {
	if old.TeamAdmins[me] != ns.TeamAdmins[me] {
		lines = append(lines, either(ns.TeamAdmins[me], "made team admin", "no longer team admin"))
	}
	was, is := old.Members[me].Scopes, ns.Members[me].Scopes
	for _, sc := range is {
		if !slices.Contains(was, sc) {
			lines = append(lines, "added to scope "+sc)
		}
	}
	for _, sc := range was {
		if !slices.Contains(is, sc) {
			lines = append(lines, "removed from scope "+sc)
		}
	}
	for sc := range ns.Scopes {
		if a, b := old.Scopes[sc][me], ns.Scopes[sc][me]; a != b {
			lines = append(lines, either(b, "made admin of scope ", "no longer admin of scope ")+sc)
		}
	}
	for sc := range old.Scopes {
		if _, ok := ns.Scopes[sc]; !ok && old.Scopes[sc][me] {
			lines = append(lines, "no longer admin of scope "+sc)
		}
	}
	for id, g := range ns.Groups {
		o := old.Groups[id]
		a, b := !o.Deleted && o.Members[me], !g.Deleted && g.Members[me]
		if a != b {
			lines = append(lines, either(b, "added to group ", "removed from group ")+g.Scope+"/"+g.Name)
		}
	}
	slices.Sort(lines)
	return lines
}

// either is yes when b holds, else no.
func either(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}
