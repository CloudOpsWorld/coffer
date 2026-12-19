package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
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
// holds only High and the batch's commitment root (AlertBatch.Root,
// T11-5) (proto.AlertBatchRecord, 40 bytes; Carried is in the batch's
// salted rest). No one reads a batch through the
// chain, so nothing a member or witness checks is lost; the leaf still
// commits to the batch.
//
// At the batch instant, under s.mu, the server writes the batch file and
// the record (two synced writes, whatever the batch holds). The batch's
// commitment (its tree's root, T11-5: about 130 hashes for a small
// batch, some 19 ms in a decoy flood) is built just before, without s.mu
// (prebuildAlertBatch, T11-7), and used only if the batch is still
// byte for byte the one it was built from when s.mu is held again; else
// it is built again, up to maxBatchBuilds times, and the last time under
// s.mu (a server busy enough to change every build: the bound before).
// Per-alert work also remains under s.mu (S4), all in memory but the
// file: each decoy alert's last-use note, the batch body's encoding and
// the file's write (both sized by the alert count, at most
// proto.MaxBodyAlertBatch), and each alert's recipients (a lookup per
// (scope, subject), memoized). The
// signatures and mail writes run after s.mu is released (s.post), so no
// request waits on them. With an empty or small batch that work is
// negligible; it is bounded by the batch's slots (maxBatchDecoys +
// proto.AlertBatchSlots), and only the copy of the queues left waiting
// grows with the backlog (in memory, members × decoys for the decoy one).
//
// The interval is the head interval, RepublishAfter: a batch lands in
// the next co-signed head within one more interval. Its cost is one
// chain record of 224 bytes (the header, the 40-byte body) and one
// 32-byte leaf in memory per interval, 360 a day: about 81 KB of records
// and 11.5 KB of leaves a day, 29 MB and 4.2 MB a year; plus one batch
// file and delivered mark per interval (the file 14 bytes when empty,
// about 600 bytes an alert, at most proto.MaxBodyAlertBatch, about
// 2.4 MB), server-only, which a retention period may prune apart from the
// chain, never the latest. It makes no head (chain growth alone makes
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

// queuedAlert is an alert waiting for its batch, the chain index of the
// record of the action it is about (or the chain's size then, for an
// action with no record of its own), and a log size at or below the one
// at that action (the batch's Log, N4).
type queuedAlert struct {
	a   proto.Alert
	src uint64
	log uint64
	// ex: who it must not reach besides its subject (alertExclude).
	ex alertExclude
	// last is the latest use a coalesced decoy alert counts (a.Time is
	// the earliest; R7), 0 for one use.
	last int64
}

// decoyKey is what decoy alerts are coalesced by.
type decoyKey struct {
	subject [32]byte
	item    [16]byte
}

// queueLog is the log size to queue an alert with: the log's size now,
// or, while rederiveDecoys runs, the last batch's Log (the action was at
// that size or later).
func (s *Server) queueLog() uint64 {
	if s.rederiveLog != nil {
		return *s.rederiveLog
	}
	if s.cur == nil {
		return 0
	}
	return s.cur.Seq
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
// counted in its rule's overflow. ex is who it must not reach besides
// its subject: a repeat is one with the same ex. Call with s.mu held.
func (s *Server) queueAlert(a proto.Alert, src uint64, ex alertExclude) {
	if a.Rule == proto.RuleDecoy {
		s.queueDecoy(a, src)
		return
	}
	for i := range s.alertQueue {
		q := &s.alertQueue[i]
		if sameAlert(q.a, a) && q.ex.same(ex) {
			q.a.Count = satAdd(max(q.a.Count, 1), max(a.Count, 1))
			q.a.Suppressed = satAdd(q.a.Suppressed, a.Suppressed)
			q.a.Time, q.src, q.log = min(q.a.Time, a.Time), min(q.src, src), min(q.log, s.queueLog())
			return
		}
	}
	if len(s.alertQueue) >= maxAlertQueue {
		s.alertOverflow[a.Rule] = satAdd(s.alertOverflow[a.Rule], 1)
		return
	}
	s.addOverflow(&a)
	s.alertQueue = append(s.alertQueue, queuedAlert{a: a, src: src, log: s.queueLog(), ex: ex})
}

// queueDecoy queues decoy alert a (T8-8). Decoy alerts are never dropped
// and go first in every batch: an insider cannot crowd one out with other
// rules' alerts. They are coalesced per (subject, item): a later use of
// the same decoy by the same member adds its Count, keeps the earliest
// time and src and the latest time (R7, named in the note when the batch
// is sent), and adds its use to the note ("request, version fetch"), so
// the queue holds at most one per member and decoy (members × decoys).
// decoyQIdx finds the waiting one in constant time (R6). Call with s.mu
// held.
func (s *Server) queueDecoy(a proto.Alert, src uint64) {
	k := decoyKey{a.Subject, a.Item}
	if i, ok := s.decoyQIdx[k]; ok {
		q := &s.decoyQueue[i]
		q.last = max(q.last, q.a.Time, a.Time)
		q.a.Count = satAdd(max(q.a.Count, 1), max(a.Count, 1))
		q.a.Time, q.src, q.log = min(q.a.Time, a.Time), min(q.src, src), min(q.log, s.queueLog())
		if !slices.Contains(strings.Split(q.a.Note, ", "), a.Note) {
			q.a.Note = cleanAlertText(q.a.Note+", "+a.Note, proto.MaxAlertNote)
		}
		return
	}
	if s.decoyQIdx == nil {
		s.decoyQIdx = make(map[decoyKey]int)
	}
	s.decoyQIdx[k] = len(s.decoyQueue)
	s.decoyQueue = append(s.decoyQueue, queuedAlert{a: a, src: src, log: s.queueLog()})
}

// lastUseNote adds a coalesced decoy alert's latest use time to its note
// (R7): the alert's Time is the earliest.
func lastUseNote(q queuedAlert) string {
	if q.last == 0 || q.last == q.a.Time {
		return q.a.Note
	}
	add := "; last use " + time.Unix(q.last, 0).UTC().Format(time.RFC3339)
	return cleanAlertText(q.a.Note, proto.MaxAlertNote-len(add)) + add
}

// nextAlertBatch is when the batch after now is due: the next multiple of
// AlertBatchInterval (headInterval: Config.HeadInterval in tests). The
// schedule depends on the clock alone.
func (s *Server) nextAlertBatch(now time.Time) time.Time {
	d := s.headInterval()
	return now.Truncate(d).Add(d)
}

// tickAlertBatch writes the alert batch when it is due (tickLocked): at
// most one a tick, none to catch up after a gap. Call with s.mu held,
// after genesis.
// pre, from prebuildAlertBatch, is used if it is still the batch due.
func (s *Server) tickAlertBatch(now time.Time, pre *builtBatch) {
	if now.Before(s.alertBatchAt) {
		return
	}
	s.alertBatchAt = s.nextAlertBatch(now)
	s.alertBatchFrom(pre)
}

// builtBatch is an alert batch built without s.mu: its seed, its body
// and its commitment's root.
type builtBatch struct {
	seed [32]byte
	body []byte
	root [32]byte
}

// maxBatchBuilds is how many times prebuildAlertBatch builds a batch
// that changed while it was built.
const maxBatchBuilds = 3

// alertBuildHook, when set (tests), runs as prebuildAlertBatch builds a
// batch's root, without s.mu.
var alertBuildHook func()

// prebuildAlertBatch builds the commitment of the alert batch due at now
// (nil if none is) without s.mu: it takes the batch under s.mu, builds
// its root with s.mu released, and takes s.mu again; if the batch
// changed meanwhile (a record, an alert queued or coalesced: its body
// differs), it builds it again, at most maxBatchBuilds times in all.
// alertBatchFrom uses the result only if the batch it writes is still
// that body. Call with s.mu held, after genesis; it holds it again on
// return (released in between).
func (s *Server) prebuildAlertBatch(now time.Time) *builtBatch {
	if now.Before(s.alertBatchAt) {
		return nil
	}
	pre := &builtBatch{}
	// The batch's secret: its commitment's slots, salts and pads (T11-5).
	// crypto/rand does not fail (Go 1.24).
	_, _ = rand.Read(pre.seed[:])
	for k := range maxBatchBuilds {
		b, _, _, _ := s.planAlertBatch(pre.seed)
		body := b.Marshal()
		if k > 0 && bytes.Equal(body, pre.body) {
			break
		}
		s.mu.Unlock()
		if alertBuildHook != nil {
			alertBuildHook()
		}
		root := b.Root()
		s.mu.Lock()
		pre.body, pre.root = body, root
	}
	return pre
}

// maxBatchDecoys is proto.MaxBatchDecoys (a var for tests).
var maxBatchDecoys = proto.MaxBatchDecoys

// delivery is one alert to one recipient, sent after s.mu is released.
type delivery struct {
	admin [32]byte
	a     proto.Alert
}

// alertBatchHook, when set, runs as each batch's mail is delivered
// (tests: it checks s.mu is not held).
var alertBatchHook func()

// alertBatch writes one alert batch: every waiting decoy alert first (up
// to proto.MaxBatchDecoys, R4), then the others, at most
// proto.AlertBatchSlots, each with Chain the record's index; the rest
// wait for the next batch, decoy alerts still first. The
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
// Under s.mu it writes the file and the record (two synced writes), and
// does per-alert work bounded by the batch's slots, not the backlog (S4):
// each decoy alert's last-use note, the body's encoding and the file's
// write (sized by the alerts sent), the root only when it was not built
// without s.mu (alertBatchFrom), and each alert's recipients, an
// in-memory lookup per (scope, subject) (alertUnsent counts the alerts
// with none); the queues left waiting are cloned and the decoy index
// rebuilt (sized by the decoy backlog, members × decoys). The alerts are
// signed, mailed and logged by s.post, after s.mu is released (T8-9),
// which then marks the batch delivered (R5: at load an unmarked latest
// batch is mailed again). Call with s.mu held, after genesis.
func (s *Server) alertBatch() { s.alertBatchFrom(nil) }

// alertBatchFrom is alertBatch with the root pre built without s.mu
// (prebuildAlertBatch), used if the batch is still pre's body; nil, or a
// batch that changed since, is built here.
func (s *Server) alertBatchFrom(pre *builtBatch) {
	idx := uint64(len(s.chainLeaves))
	var seed [32]byte
	if pre != nil {
		seed = pre.seed
	} else {
		_, _ = rand.Read(seed[:]) // the batch's secret (T11-5)
	}
	b, sent, decoyRest, otherRest := s.planAlertBatch(seed)
	body := b.Marshal()
	var digest [32]byte // the commitment (T11-5): one alert provable alone
	if pre != nil && bytes.Equal(pre.body, body) {
		digest = pre.root
	} else {
		digest = b.Root()
	}
	var err error
	if storeFail != nil && storeFail("alert-batch") {
		err = fmt.Errorf("injected")
	} else {
		err = s.st.PutAlertBatch(idx, body)
	}
	if err == nil {
		rec := proto.AlertBatchRecord{High: b.High, Digest: digest}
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
	written := uint64(len(s.chainLeaves)) > idx
	s.decoyQueue, s.alertQueue = slices.Clone(decoyRest), slices.Clone(otherRest)
	clear(s.decoyQIdx)
	for i, q := range s.decoyQueue {
		s.decoyQIdx[decoyKey{q.a.Subject, q.a.Item}] = i
	}
	alerts := make([]proto.Alert, len(sent))
	exs := make([]alertExclude, len(sent))
	for i, q := range sent {
		alerts[i], exs[i] = q.a, q.ex
	}
	ds, unsent := s.batchDeliveries(alerts, exs)
	// An admin demoted between here and the delivery still gets the
	// alerts of this batch, raised while it was one (a window of one
	// unlock; dropDemotedAlerts takes back only what waits).
	s.post = append(s.post, func() {
		if alertBatchHook != nil {
			alertBatchHook()
		}
		for _, a := range unsent {
			s.logf("alert %s (scope %q): no admin but its subject; recorded only", proto.RuleName(a.Rule), a.Scope)
		}
		for _, d := range ds {
			s.deliverAlert(d.admin, d.a)
		}
		if written {
			if err := s.st.MarkAlertBatchDelivered(idx); err != nil {
				s.logf("alert batch %d: its delivered mark failed (a restart mails it again): %v", idx, err)
			}
		}
	})
}

// planAlertBatch is the alert batch the queues make now, with seed as
// its secret (alertBatch): the alerts sent (each decoy alert's last-use
// note made, Chain the next record's index) and the queues left
// waiting. It changes nothing. Call with s.mu held.
func (s *Server) planAlertBatch(seed [32]byte) (b proto.AlertBatch, sent, decoyRest, otherRest []queuedAlert) {
	idx := uint64(len(s.chainLeaves))
	nd := min(len(s.decoyQueue), maxBatchDecoys)
	no := min(len(s.alertQueue), proto.AlertBatchSlots)
	sent = append(slices.Clone(s.decoyQueue[:nd]), s.alertQueue[:no]...)
	for i := range sent[:nd] {
		sent[i].a.Note = lastUseNote(sent[i])
	}
	decoyRest, otherRest = s.decoyQueue[nd:], s.alertQueue[no:]
	b = proto.AlertBatch{High: idx, Carried: uint32(len(decoyRest) + len(otherRest)), Log: s.cur.Seq, Overflow: maps.Clone(s.alertOverflow),
		Seed: seed}
	for _, q := range decoyRest {
		b.High, b.Log = min(b.High, q.src), min(b.Log, q.log)
	}
	for i := range sent {
		sent[i].a.Chain = idx
		b.Alerts = append(b.Alerts, sent[i].a)
		if len(sent[i].ex.ids) > 0 {
			if b.Exclude == nil {
				b.Exclude = make([][][32]byte, len(sent))
			}
			b.Exclude[i] = sent[i].ex.ids
		}
	}
	return b, sent, decoyRest, otherRest
}

// batchDeliveries is each alert's deliveries, its recipients looked up
// once per (scope, subject) less those exs[i] keeps alert i from, and
// the alerts with no recipient (alertUnsent counts them). Call with s.mu
// held.
func (s *Server) batchDeliveries(alerts []proto.Alert, exs []alertExclude) (ds []delivery, unsent []proto.Alert) {
	type key struct {
		scope   string
		subject [32]byte
	}
	memo := map[key][][32]byte{}
	for i, a := range alerts {
		k := key{a.Scope, a.Subject}
		to, ok := memo[k]
		if !ok {
			to = s.alertRecipients(a.Scope, a.Subject)
			memo[k] = to
		}
		to = exs[i].filter(to)
		if len(to) == 0 {
			s.alertUnsent = satAdd(s.alertUnsent, 1)
			unsent = append(unsent, a)
		}
		for _, admin := range to {
			ds = append(ds, delivery{admin, a})
		}
	}
	return ds, unsent
}

// checkLastBatch finishes the latest alert batch at load (after
// rederiveDecoys). A batch file that was lost or no longer matches its
// record (R2) does not stop the server: re-derivation judged admin roles
// at load (Log unknown), and the team admins get a RuleAlertBatchLost
// alert saying so. A batch with no delivered mark (a crash between its
// record and its mail, R5) is mailed again, then marked: its alerts may
// arrive twice, never not at all. Call with s.mu held, after genesis.
func (s *Server) checkLastBatch() {
	x := &s.chainIdx
	if !x.hasBatch {
		return
	}
	if x.batchErr != nil {
		s.logf("alert batch %d: %v; decoy uses re-derived with admin roles judged at load", x.lastBatch, x.batchErr)
		s.raise(proto.Alert{Rule: proto.RuleAlertBatchLost,
			Note: fmt.Sprintf("alert batch %d (chain record %d) was lost or changed; its alerts may not have been sent", x.lastBatch, x.lastBatch)}, false)
		return
	}
	done, err := s.st.AlertBatchDelivered(x.lastBatch)
	if err != nil || done {
		return
	}
	// Each alert's exclusions are in the batch body, in full.
	exs := make([]alertExclude, len(x.lastAlerts))
	for i := range x.lastExclude {
		exs[i] = alertExclude{ids: x.lastExclude[i]}
	}
	ds, unsent := s.batchDeliveries(x.lastAlerts, exs)
	for _, a := range unsent {
		s.logf("alert %s (scope %q): no admin but its subject; recorded only", proto.RuleName(a.Rule), a.Scope)
	}
	for _, d := range ds {
		s.deliverAlert(d.admin, d.a)
	}
	if err := s.st.MarkAlertBatchDelivered(x.lastBatch); err != nil {
		s.logf("alert batch %d: its delivered mark failed: %v", x.lastBatch, err)
	}
	if len(x.lastAlerts) > 0 {
		s.logf("alert batch %d: not marked delivered; its %d alerts mailed again", x.lastBatch, len(x.lastAlerts))
	}
}

// alertBatchOf reads the batch of KindAlertBatch record i and checks it
// against the record's digest (its commitment's root, T11-5): the
// server-side reader of batches (the report, chainRecords). It reads the
// store only (records and batch files are written once), so it needs no
// s.mu.
func (s *Server) alertBatchOf(i uint64) (proto.AlertBatch, error) {
	ab, _, err := s.alertBatchTree(i)
	return ab, err
}

// alertBatchTree is alertBatchOf with the batch's commitment tree (built
// to check it, kept for its proofs) and its record's leaf. The record and
// the file are read each time; the tree is taken from s.batchTrees when
// both are the bytes it was built from (T11-7), else built and checked
// again. A read, decode or check that fails drops the batch's entry. The
// batch returned may be shared: callers do not change it.
func (s *Server) alertBatchTree(i uint64) (proto.AlertBatch, batchTree, error) {
	ab, bt, err := s.readBatchTree(i)
	if err != nil {
		s.batchTrees.drop(i)
	}
	return ab, bt, err
}

func (s *Server) readBatchTree(i uint64) (proto.AlertBatch, batchTree, error) {
	leaf, err := s.st.ChainRecord(i)
	if err != nil {
		return proto.AlertBatch{}, batchTree{}, err
	}
	r, err := chain.Unmarshal(leaf)
	if err != nil {
		return proto.AlertBatch{}, batchTree{}, err
	}
	if r.Kind != chain.KindAlertBatch {
		return proto.AlertBatch{}, batchTree{}, fmt.Errorf("server: chain record %d is a %s, not an alert batch", i, r.Kind)
	}
	b, err := s.st.AlertBatch(i)
	if err != nil {
		return proto.AlertBatch{}, batchTree{}, err
	}
	sum := sha256.Sum256(b)
	if ab, bt, ok := s.batchTrees.get(i, leaf, sum); ok {
		return ab, bt, nil
	}
	ab, err := proto.UnmarshalAlertBatch(b)
	if err != nil {
		return proto.AlertBatch{}, batchTree{}, fmt.Errorf("%w: alert batch %d: %w", errBatchChanged, i, err)
	}
	if batchTreeHook != nil {
		batchTreeHook(i)
	}
	t := ab.Tree()
	if t.Root() != r.Digest {
		return proto.AlertBatch{}, batchTree{}, fmt.Errorf("%w: alert batch %d does not match its chain record", errBatchChanged, i)
	}
	bt := batchTree{tree: t, leaf: leaf}
	s.batchTrees.put(i, sum, len(b), len(ab.Alerts), ab, bt)
	return ab, bt, nil
}

// batchTreeHook, when set (tests), is called as each batch tree is built
// by alertBatchTree, with its index.
var batchTreeHook func(i uint64)

// The batch tree cache's bounds (T11-7): at most maxCachedBatches
// batches, and maxCachedBatchBytes by its estimate (cachedBatchCost);
// a batch costing more alone is not kept. A report page reads at most
// maxPageBatches batches; the cache saves the trees a page cut in a
// batch, a page asked again, and another admin's report read again.
const (
	maxCachedBatches    = 16
	maxCachedBatchBytes = 32 << 20
)

// cachedBatchCost estimates the memory of a cached batch of n alerts
// whose file is size bytes: the decoded batch (about its file's size)
// and its tree's nodes (BatchTreeDepth map entries of about 80 bytes for
// each alert, the overflow counts and the rest).
func cachedBatchCost(size, n int) int { return size + (n+2)*proto.BatchTreeDepth*80 }

// batchTreeCache is the least recently used alert batches' trees, by
// batch index (batch files are written once): each with its record's
// leaf and its file's SHA-256, which a hit must match. Its own lock:
// report pages read it without s.mu.
type batchTreeCache struct {
	mu      sync.Mutex
	entries map[uint64]*cachedBatch
	order   []uint64 // least recently used first
	bytes   int
}

type cachedBatch struct {
	file [32]byte
	cost int
	ab   proto.AlertBatch
	bt   batchTree
}

func (c *batchTreeCache) get(i uint64, leaf []byte, file [32]byte) (proto.AlertBatch, batchTree, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[i]
	if !ok || e.file != file || !bytes.Equal(e.bt.leaf, leaf) {
		return proto.AlertBatch{}, batchTree{}, false
	}
	c.touch(i)
	return e.ab, e.bt, true
}

func (c *batchTreeCache) put(i uint64, file [32]byte, size, n int, ab proto.AlertBatch, bt batchTree) {
	cost := cachedBatchCost(size, n)
	if cost > maxCachedBatchBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[uint64]*cachedBatch)
	}
	c.remove(i)
	for len(c.order) > 0 && (len(c.order) >= maxCachedBatches || c.bytes+cost > maxCachedBatchBytes) {
		c.remove(c.order[0])
	}
	c.entries[i] = &cachedBatch{file: file, cost: cost, ab: ab, bt: bt}
	c.order = append(c.order, i)
	c.bytes += cost
}

func (c *batchTreeCache) drop(i uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.remove(i)
}

// len is the number of batches cached.
func (c *batchTreeCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// touch moves i to the most recently used end. Call with c.mu held.
func (c *batchTreeCache) touch(i uint64) {
	if k := slices.Index(c.order, i); k >= 0 {
		c.order = append(slices.Delete(c.order, k, k+1), i)
	}
}

// remove drops i, if cached. Call with c.mu held.
func (c *batchTreeCache) remove(i uint64) {
	e, ok := c.entries[i]
	if !ok {
		return
	}
	delete(c.entries, i)
	c.bytes -= e.cost
	if k := slices.Index(c.order, i); k >= 0 {
		c.order = slices.Delete(c.order, k, k+1)
	}
}

// batchTree is a batch's commitment tree and its chain record's leaf.
type batchTree struct {
	tree *merkle.Sparse
	leaf []byte
}

// errBatchChanged: an alert batch's file no longer matches its chain
// record, or does not decode (alertBatchOf).
var errBatchChanged = errors.New("server: alert batch changed")

// decoyUse is a chain record that names a member's use of an item (its
// fetch, request, approval to it, release, new version or bad re-wrap
// report), past the last alert batch's High: loadChain keeps them, and rederiveDecoys queues their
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
	case chain.KindBadReport:
		u.what = "bad re-wrap report" // a bad wrap's names no item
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
// Admin status (N4): a chain record carries no log size, so the state at
// a use is not known exactly. The last batch's Log is a log size at or
// below every re-derived use's, and the roles history (s.roles) knows who
// held which admin role then: a member is exempt only if an admin of the
// scope both then and at load. So a member made an admin of the scope
// between its use and the crash is still alerted on; so is one demoted
// (an extra alert, never a missing one). A member demoted and made an
// admin again within the window is not (judged an admin throughout).
// Where the history does not cover Log (a batch record that does not
// decode, a history restarted past it), it is judged at load.
func (s *Server) rederiveDecoys() {
	log, ok := s.chainIdx.batchLog, s.chainIdx.batchLogOK && s.roles.Covers(s.chainIdx.batchLog)
	s.rederiveLog = &log
	defer func() { s.rederiveLog = nil }()
	for _, u := range s.chainIdx.uses {
		if at, ok := s.chainIdx.settingAt[u.item]; ok && u.index <= at {
			continue // used before the mark that holds now
		}
		if !s.decoys[u.item] {
			continue
		}
		scope := s.decoyScopeOf(u.item)
		if s.isAdminOf(u.member, scope) && (!ok || s.roles.ScopeAdminAt(scope, u.member, log)) {
			continue
		}
		s.raiseAt(proto.Alert{Rule: proto.RuleDecoy, Time: u.time, Scope: scope, Subject: u.member, Item: u.item, Count: 1, Note: u.what}, false, u.index)
	}
	s.chainIdx.uses = nil
}
