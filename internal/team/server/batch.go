package server

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/proto"
)

// Alert batches (P6-8 as amended). An alert about a member (one with a
// Subject) is queued when it is raised and sent with the next batch: once
// per AlertBatchInterval the server writes exactly one KindAlertBatch
// record, whether the batch holds alerts or not, then delivers the
// alerts it holds. The chain then grows by one record of one size per
// interval whatever the members did, and the alert's work is done at the
// interval, off every member's request: neither tells a member that an
// alert names it (a decoy fetch costs what any fetch costs).
//
// The batch itself (proto.AlertBatch: the alerts, High, Carried, the
// rules' overflow counts) is kept by the server in its own file
// (store.PutAlertBatch), written and synced before the record; the record
// holds only High, Carried and the batch's SHA-256
// (proto.AlertBatchRecord, 44 bytes). No one reads a batch through the
// chain, so nothing a member or witness checks is lost; the leaf still
// commits to the batch.
//
// The batch instant is the same work whatever the batch holds: under s.mu
// the server writes the batch file and the record (two synced writes)
// and works out each alert's recipients in memory; the signatures and
// mail writes run after s.mu is released (s.post), so no request waits on
// them and none can time how many alerts were sent.
//
// The interval is the head interval, RepublishAfter: a batch lands in
// the next co-signed head within one more interval. Its cost is one
// chain record of 228 bytes (the header, the 44-byte body) and one
// 32-byte leaf in memory per interval, 360 a day: about 83 KB of records
// and 11.5 KB of leaves a day, 30 MB and 4.2 MB a year; plus one batch
// file per interval (14 bytes when empty, at most
// proto.MaxBodyAlertBatch, about 4.8 KB), server-only, which a retention period may
// prune apart from the chain. It makes no head (chain growth alone makes
// none, P6-3) and no witness request: a witness checks the chain's growth
// with one consistency proof per head as before, O(log n) hashes.
// Receipts never name a batch (no one reads it), so ReceiptGrace needs no
// change; it is 15 minutes, above the interval all the same.
const AlertBatchInterval = RepublishAfter

// maxAlertQueue caps the alerts other than decoy alerts waiting for a
// batch: four batches' worth. Such an alert that finds the queue full,
// and no waiting alert it is a repeat of, is only counted (alertOverflow:
// the next alert of its rule names the count, and every batch records the
// counts not yet named). Decoy alerts are never dropped (decoyQueue).
const maxAlertQueue = 4 * proto.AlertBatchSlots

// queuedAlert is an alert waiting for its batch, and the chain index of
// the record of the action it is about (or the chain's size then, for an
// action with no record of its own).
type queuedAlert struct {
	a   proto.Alert
	src uint64
}

// sameAlert reports whether a and b are the same alert but for their
// times and counts: a repeat is counted in the waiting one, not queued
// again.
func sameAlert(a, b proto.Alert) bool {
	return a.Rule == b.Rule && a.Scope == b.Scope && a.Subject == b.Subject && a.Item == b.Item && a.Grant == b.Grant &&
		a.Group == b.Group && a.Source == b.Source && a.Note == b.Note
}

// queueAlert queues a for the next batch (raise, for an alert with a
// Subject). A decoy alert goes to decoyQueue (queueDecoy). Any other: a
// repeat of a waiting alert adds its Count (at least 1) and Suppressed to
// it, keeping the earliest time and src; past maxAlertQueue it is only
// counted in its rule's overflow. Call with s.mu held.
func (s *Server) queueAlert(a proto.Alert, src uint64) {
	if a.Rule == proto.RuleDecoy {
		s.queueDecoy(a, src)
		return
	}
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

// queueDecoy queues decoy alert a (T8-8). Decoy alerts are never dropped
// and go first in every batch: an insider cannot crowd one out with other
// rules' alerts. They are coalesced per (subject, item): a later use of
// the same decoy by the same member adds its Count, keeps the earliest
// time and src, and adds its use to the note ("request, version fetch"),
// so the queue holds at most one per member and decoy (members × decoys).
// Call with s.mu held.
func (s *Server) queueDecoy(a proto.Alert, src uint64) {
	for i := range s.decoyQueue {
		q := &s.decoyQueue[i]
		if q.a.Subject != a.Subject || q.a.Item != a.Item {
			continue
		}
		q.a.Count = satAdd(max(q.a.Count, 1), max(a.Count, 1))
		q.a.Time, q.src = min(q.a.Time, a.Time), min(q.src, src)
		if !slices.Contains(strings.Split(q.a.Note, ", "), a.Note) {
			q.a.Note = cleanAlertText(q.a.Note+", "+a.Note, proto.MaxAlertNote)
		}
		return
	}
	s.decoyQueue = append(s.decoyQueue, queuedAlert{a, src})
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

// delivery is one alert to one recipient, sent after s.mu is released.
type delivery struct {
	admin [32]byte
	a     proto.Alert
}

// alertBatchHook, when set, runs as each batch's mail is delivered
// (tests: it checks s.mu is not held).
var alertBatchHook func()

// alertBatch writes one alert batch: the waiting decoy alerts first, then
// the others, at most proto.AlertBatchSlots, each with Chain the record's
// index; the rest wait for the next batch, decoy alerts still first. The
// batch is written even when the queues are empty: first its file, then
// its KindAlertBatch record. Its High is the lowest src of the decoy
// alerts left waiting, or the record's own index: every decoy alert of a
// record below it is in this batch or an earlier one (the other rules'
// alerts are not re-derived, T8-6). Its Overflow is every rule's count
// not yet named in an alert. A file or record that fails is logged and
// its alerts are sent all the same with Chain NoChain (F22); the High in
// the chain stays the last batch's, so a restart re-derives their decoy
// alerts (sent twice, never lost).
//
// Under s.mu it only writes the file and the record and finds each
// alert's recipients (alertUnsent counts those with none); the alerts are
// signed and mailed by s.post, after s.mu is released (T8-9). Call with
// s.mu held, after genesis.
func (s *Server) alertBatch() {
	idx := uint64(len(s.chainLeaves))
	nd := min(len(s.decoyQueue), proto.AlertBatchSlots)
	no := min(len(s.alertQueue), proto.AlertBatchSlots-nd)
	sent := append(slices.Clone(s.decoyQueue[:nd]), s.alertQueue[:no]...)
	decoyRest, otherRest := s.decoyQueue[nd:], s.alertQueue[no:]
	b := proto.AlertBatch{High: idx, Carried: uint32(len(decoyRest) + len(otherRest)), Overflow: maps.Clone(s.alertOverflow)}
	for _, q := range decoyRest {
		b.High = min(b.High, q.src)
	}
	for i := range sent {
		sent[i].a.Chain = idx
		b.Alerts = append(b.Alerts, sent[i].a)
	}
	body := b.Marshal()
	digest := sha256.Sum256(body)
	var err error
	if storeFail != nil && storeFail("alert-batch") {
		err = fmt.Errorf("injected")
	} else {
		err = s.st.PutAlertBatch(idx, body)
	}
	if err == nil {
		rec := proto.AlertBatchRecord{High: b.High, Carried: b.Carried, Digest: digest}
		if _, perr := s.record(chain.Record{Kind: chain.KindAlertBatch, Actor: s.nodeID, Digest: digest, Body: rec.Marshal()}); perr != nil {
			err = perr
		}
	}
	if err != nil {
		s.logf("alert batch: its chain record failed, %d alerts delivered without one: %v", len(sent), err)
		if uint64(len(s.chainLeaves)) == idx { // not written
			for i := range sent {
				sent[i].a.Chain = proto.NoChain
			}
		}
	}
	s.decoyQueue, s.alertQueue = slices.Clone(decoyRest), slices.Clone(otherRest)
	var ds []delivery
	for _, q := range sent {
		to := s.alertRecipients(q.a.Scope, q.a.Subject)
		if len(to) == 0 {
			s.alertUnsent = satAdd(s.alertUnsent, 1)
			s.logf("alert %s (scope %q): no admin but its subject; recorded only", proto.RuleName(q.a.Rule), q.a.Scope)
		}
		for _, admin := range to {
			ds = append(ds, delivery{admin, q.a})
		}
	}
	// An admin demoted between here and the delivery still gets the
	// alerts of this batch, raised while it was one (a window of one
	// unlock; dropDemotedAlerts takes back only what waits).
	s.post = append(s.post, func() {
		if alertBatchHook != nil {
			alertBatchHook()
		}
		for _, d := range ds {
			s.deliverAlert(d.admin, d.a)
		}
	})
}

// alertBatchOf reads the batch of KindAlertBatch record i and checks it
// against the record's digest: the server-side reader of batches (Task
// 11's report). Call with s.mu held.
func (s *Server) alertBatchOf(i uint64) (proto.AlertBatch, error) {
	r, err := s.chainRecord(i)
	if err != nil {
		return proto.AlertBatch{}, err
	}
	if r.Kind != chain.KindAlertBatch {
		return proto.AlertBatch{}, fmt.Errorf("server: chain record %d is a %s, not an alert batch", i, r.Kind)
	}
	b, err := s.st.AlertBatch(i)
	if err != nil {
		return proto.AlertBatch{}, err
	}
	if sha256.Sum256(b) != r.Digest {
		return proto.AlertBatch{}, fmt.Errorf("server: alert batch %d does not match its chain record", i)
	}
	return proto.UnmarshalAlertBatch(b)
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
//
// Admin status is judged at load, on the current state (N4): a chain
// record carries no log size, so the state at the use is not known from
// it. A member who used a decoy and was made an admin of its scope before
// the crash is not alerted on again; one who was an admin then and is not
// now is (an extra alert, never a missing one).
func (s *Server) rederiveDecoys() {
	for _, u := range s.chainIdx.uses {
		if at, ok := s.chainIdx.settingAt[u.item]; ok && u.index <= at {
			continue // used before the mark that holds now
		}
		s.noteDecoyAt(u.member, u.item, u.what, u.time, u.index)
	}
	s.chainIdx.uses = nil
}
