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
// (never the server's unsigned metadata), "" for an event or when not
// known: only it decides that the member left the scope (F27).
type Receipt struct {
	Index  uint64
	Kind   chain.Kind
	Digest [32]byte
	Item   [16]byte
	V      uint64
	Made   int64
	Scope  string
}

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

// removeReceipts drops the receipts of done from the list, by value: a
// receipt added meanwhile stays.
func (c *Client) removeReceipts(done []Receipt) {
	if len(done) == 0 {
		return
	}
	gone := make(map[Receipt]bool, len(done))
	for _, r := range done {
		gone[r] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receipts = slices.DeleteFunc(c.receipts, func(r Receipt) bool { return gone[r] })
	for _, r := range done {
		delete(c.checkFails, r)
	}
}

// failedCheck counts a failed check of the covered receipt r; it reports
// whether r is now missing (maxCheckFailures failures and past the grace).
func (c *Client) failedCheck(r Receipt, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checkFails == nil {
		c.checkFails = map[Receipt]int{}
	}
	c.checkFails[r]++
	return c.checkFails[r] >= maxCheckFailures && pastGrace(r, now)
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
		if r.Kind != chain.KindVersion || r.Scope == "" || readsScope(st, me, r.Scope) {
			return false
		}
		delete(c.checkFails, r)
		return true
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
// Confirmed receipts leave the list here; the missing ones are returned
// and stay listed (Sync removes them once the head is committed, so a
// sync that fails after this reports them again next time). A connection
// failure, or a refusal an honest server can give (CodeInternal,
// CodeUnavailable), stops the checks and is returned with what was found
// so far: the receipts not covered past the grace are still missing, and
// each covered one left unchecked counts a failure (failedCheck), missing
// at maxCheckFailures once past the grace. Any other refusal or a
// malformed answer counts that batch's receipts missing.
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
		berr := ctx.Err()
		var served map[uint64]proto.ChainLeaf
		if berr == nil {
			served, berr = c.chainProofs(s, ref, batch)
		}
		if errors.Is(berr, ErrLocked) {
			return 0, nil, berr
		}
		if berr != nil {
			for _, i := range indices[k:] {
				for _, r := range byIndex[i] {
					if c.failedCheck(r, now) {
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
	c.removeReceipts(done)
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
