package server

import (
	"crypto/sha256"
	"slices"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/proto"
)

// Alert batches (P6-8 as amended). An alert about a member (one with a
// Subject) is queued when it is raised and sent with the next batch: once
// per AlertBatchInterval the server writes exactly one KindAlertBatch
// record of proto.AlertBatchSize bytes, whether it holds alerts or not,
// then delivers the alerts it holds. The chain then grows by one record
// per interval whatever the members did, and the alert's work is done at
// the interval, off every member's request: neither tells a member that
// an alert names it (a decoy fetch costs what any fetch costs).
//
// The interval is the head interval, RepublishAfter: a batch lands in
// the next co-signed head within one more interval. Its cost is one
// record (about 4.9 KB, one store file and one 32-byte leaf in memory)
// per interval, 360 a day: about 1.7 MB and 11.5 KB of leaves a day,
// 640 MB and 4.2 MB a year. It makes no head (chain growth alone makes
// none, P6-3) and no witness request: a witness checks the chain's
// growth with one consistency proof per head as before, O(log n) hashes.
// Receipts never name a batch (no one reads it), so ReceiptGrace needs no
// change; it is 15 minutes, above the interval all the same.
const AlertBatchInterval = RepublishAfter

// maxAlertQueue caps the alerts waiting for a batch: four batches' worth.
// An alert that finds the queue full, and no waiting alert it is a repeat
// of, is only counted (alertOverflow: the next alert of its rule names
// the count).
const maxAlertQueue = 4 * proto.AlertBatchSlots

// queuedAlert is an alert waiting for its batch, and the chain index of
// the record of the action it is about (or the chain's size then, for an
// action with no record of its own).
type queuedAlert struct {
	a   proto.Alert
	src uint64
}

// sameAlert reports whether a and b are the same alert but for their
// times and counts: a repeat (a decoy fetched again) is counted in the
// waiting one, not queued again.
func sameAlert(a, b proto.Alert) bool {
	return a.Rule == b.Rule && a.Scope == b.Scope && a.Subject == b.Subject && a.Item == b.Item && a.Grant == b.Grant &&
		a.Group == b.Group && a.Source == b.Source && a.Note == b.Note
}

// queueAlert queues a for the next batch (raise, for an alert with a
// Subject). A repeat of a waiting alert adds its Count (at least 1) and
// Suppressed to it, keeping the earliest time and src; past maxAlertQueue
// an alert is only counted in its rule's overflow. Call with s.mu held.
func (s *Server) queueAlert(a proto.Alert, src uint64) {
	for i := range s.alertQueue {
		q := &s.alertQueue[i]
		if sameAlert(q.a, a) {
			q.a.Count = satAdd(max(q.a.Count, 1), max(a.Count, 1))
			q.a.Suppressed = satAdd(q.a.Suppressed, a.Suppressed)
			q.a.Time, q.src = min(q.a.Time, a.Time), min(q.src, src)
			return
		}
	}
	if len(s.alertQueue) >= maxAlertQueue {
		s.alertOverflow[a.Rule] = satAdd(s.alertOverflow[a.Rule], 1)
		return
	}
	s.addOverflow(&a)
	s.alertQueue = append(s.alertQueue, queuedAlert{a, src})
}

// nextAlertBatch is when the batch after now is due: the next multiple of
// AlertBatchInterval. The schedule depends on the clock alone.
func nextAlertBatch(now time.Time) time.Time {
	return now.Truncate(AlertBatchInterval).Add(AlertBatchInterval)
}

// tickAlertBatch writes the alert batch when it is due (tickLocked): at
// most one a tick, none to catch up after a gap. Call with s.mu held,
// after genesis.
func (s *Server) tickAlertBatch(now time.Time) {
	if now.Before(s.alertBatchAt) {
		return
	}
	s.alertBatchAt = nextAlertBatch(now)
	s.alertBatch()
}

// alertBatch writes one KindAlertBatch record holding the first
// proto.AlertBatchSlots queued alerts, each with Chain the record's
// index, then sends them (sendAlert); the rest wait for the next batch.
// The record is written even when the queue is empty. Its High is the
// lowest src of the alerts left waiting, or the record's own index: every
// decoy alert of a record below it is in this batch or an earlier one.
// A record that fails is logged and its alerts are sent all the same
// with Chain NoChain (F22); the High in the chain stays the last batch's,
// so a restart re-derives their decoy alerts (sent twice, never lost).
// Call with s.mu held, after genesis.
func (s *Server) alertBatch() {
	idx := uint64(len(s.chainLeaves))
	n := min(len(s.alertQueue), proto.AlertBatchSlots)
	sent, rest := s.alertQueue[:n], s.alertQueue[n:]
	b := proto.AlertBatch{High: idx, Carried: uint32(len(rest))}
	for _, q := range rest {
		b.High = min(b.High, q.src)
	}
	for i := range sent {
		sent[i].a.Chain = idx
		b.Alerts = append(b.Alerts, sent[i].a)
	}
	body := b.Marshal()
	if _, perr := s.record(chain.Record{Kind: chain.KindAlertBatch, Actor: s.nodeID, Digest: sha256.Sum256(body), Body: body}); perr != nil {
		s.logf("alert batch: its chain record failed, %d alerts delivered without one: %v", n, perr)
		if uint64(len(s.chainLeaves)) == idx { // not written
			for i := range sent {
				sent[i].a.Chain = proto.NoChain
			}
		}
	}
	s.alertQueue = slices.Clone(rest)
	for _, q := range sent {
		s.sendAlert(q.a)
	}
}

// decoyUse is a chain record that names a member's use of an item (its
// fetch, request, approval to it, release or new version), past the last alert
// batch's High: loadChain keeps them, and rederiveDecoys queues their
// decoy alerts once the decoys are known.
type decoyUse struct {
	index  uint64
	time   int64
	member [32]byte
	item   [16]byte
	what   string
}

// decoyUseOf is the use record r (index i) names, if it is one.
func decoyUseOf(i uint64, r chain.Record) (decoyUse, bool) {
	u := decoyUse{index: i, time: r.Time, member: r.Actor, item: r.Item}
	switch r.Kind {
	case chain.KindFetch:
		u.what = "version fetch"
	case chain.KindRequest:
		u.what = "request"
	case chain.KindRelease:
		u.what = "release"
	case chain.KindApproval:
		u.member, u.what = r.Subject, "approval"
	case chain.KindVersion:
		u.what = "edit" // an admin's own version is not alerted (noteDecoyAt)
	default:
		return decoyUse{}, false
	}
	return u, r.Item != ([16]byte{})
}

// rederiveDecoys raises the decoy alert of each use past the last
// batch's High (s.chainIdx.uses) of a decoy item, marked before the use,
// by a member who is not an admin of its scope: the alerts a crash may
// have lost before their batch was written (load, after the replay and
// the settings). An alert already sent in a batch whose High stayed below
// its record (one carried over before it) is sent again. Call with s.mu
// held.
func (s *Server) rederiveDecoys() {
	for _, u := range s.chainIdx.uses {
		if at, ok := s.chainIdx.settingAt[u.item]; ok && u.index <= at {
			continue // used before the mark that holds now
		}
		s.noteDecoyAt(u.member, u.item, u.what, u.time, u.index)
	}
	s.chainIdx.uses = nil
}
