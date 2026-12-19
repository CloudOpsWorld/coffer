package server

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"coffer/internal/team/chain"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// batchesFrom is the alert batches in the chain from index from on, by
// index, each record's header and body checked.
func (f *fx) batchesFrom(from uint64) map[uint64]proto.AlertBatch {
	f.t.Helper()
	out := map[uint64]proto.AlertBatch{}
	for i, r := range f.chainRecs(from) {
		if r.Kind != chain.KindAlertBatch {
			continue
		}
		rec, err := proto.UnmarshalAlertBatchRecord(r.Body)
		if err != nil || len(r.Body) != proto.AlertBatchRecordSize || rec.Digest != r.Digest || r.Actor != f.s.nodeID ||
			r.Subject != ([32]byte{}) || r.Scope != "" || r.Item != ([16]byte{}) || r.V != 0 {
			f.t.Fatalf("batch record %d: %+v (%v)", from+uint64(i), r, err)
		}
		f.s.mu.Lock()
		b, err := f.s.alertBatchOf(from + uint64(i))
		f.s.mu.Unlock()
		if err != nil {
			f.t.Fatal(err)
		}
		if b.High != rec.High || b.Root() != rec.Digest || b.Seed == ([32]byte{}) {
			f.t.Fatalf("batch %d: record %+v, file %+v", from+uint64(i), rec, b)
		}
		out[from+uint64(i)] = b
	}
	return out
}

// toNextBatch moves the clock to the next alert batch's due time and
// ticks; it returns the index the batch was written at.
func (f *fx) toNextBatch() uint64 {
	f.t.Helper()
	f.s.mu.Lock()
	due := f.s.alertBatchAt
	f.s.mu.Unlock()
	f.clk.Add(due.Sub(f.clk.Now()))
	n := f.s.ChainLen()
	f.s.Tick()
	bs := f.batchesFrom(n)
	if len(bs) != 1 {
		f.t.Fatalf("%d batches at the interval, want 1", len(bs))
	}
	for i := range bs {
		return i
	}
	return 0
}

// TestAlertBatchEveryInterval (P6-8 as amended): the server writes exactly
// one alert batch per AlertBatchInterval, by the clock alone: an empty
// one when nothing happened (High its own index), none before it is due
// and none to catch up after a gap. Every batch record is the same size.
// An alert about a member waits for the batch: mailed with it, naming
// its record, carrying the time of the action.
func TestAlertBatchEveryInterval(t *testing.T) {
	f := newFx(t)
	f.team()
	i := f.toNextBatch()
	if b := f.batchesFrom(i)[i]; len(b.Alerts) != 0 || b.Carried != 0 || b.High != i {
		t.Fatalf("the empty interval's batch: %+v", b)
	}
	f.s.mu.Lock()
	due := f.s.alertBatchAt
	f.s.mu.Unlock()
	if due.Sub(f.clk.Now()) != AlertBatchInterval {
		t.Fatalf("the next batch is due in %v", due.Sub(f.clk.Now()))
	}
	n := f.s.ChainLen()
	f.s.tick(f.clk.Add(AlertBatchInterval - time.Second))
	if len(f.batchesFrom(n)) != 0 {
		t.Fatal("a batch before it was due")
	}
	f.s.tick(f.clk.Add(10 * AlertBatchInterval)) // a gap: one batch
	if len(f.batchesFrom(n)) != 1 {
		t.Fatal("not one batch after a gap")
	}

	at := f.clk.Now().Unix()
	f.s.mu.Lock()
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m1), Count: 1}, false)
	f.s.mu.Unlock()
	f.s.Tick() // not due yet
	f.s.mu.Lock()
	waiting := len(f.s.decoyQueue)
	f.s.mu.Unlock()
	if waiting != 1 {
		t.Fatal("the alert did not wait for its batch")
	}
	ms, _ := f.s.st.Mailbox(kid(f.f1), 0, 1<<20, 1<<30)
	for _, m := range ms {
		if m.Kind == proto.MailAlert {
			t.Fatal("mailed before its batch")
		}
	}
	i = f.toNextBatch()
	l := f.alertsOf(f.f1)
	if len(l) != 1 || l[0].Chain != i || l[0].Time != at || l[0].Subject != kid(f.m1) {
		t.Fatalf("alerts %+v, want one naming %d at %d", l, i, at)
	}
	if b := f.batchesFrom(i)[i]; len(b.Alerts) != 1 || b.Alerts[0].Subject != kid(f.m1) || b.Alerts[0].Chain != i ||
		b.Alerts[0].Dropped != 0 || b.High != i {
		t.Fatalf("the batch: %+v", b)
	}
}

// TestAlertBatchCarries: past proto.AlertBatchSlots alerts other than
// decoy alerts, the rest wait for the next batch, counted in Carried;
// they do not hold the batch's High (only decoy alerts are re-derived).
// A repeat of a waiting alert is
// counted in it; past maxAlertQueue an alert other than a decoy alert is
// counted in its rule's overflow, recorded in every batch until the next
// alert of the rule names it.
func TestAlertBatchCarries(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.mu.Lock()
	for i := range proto.AlertBatchSlots + 2 {
		f.s.raise(proto.Alert{Rule: proto.RuleOffHours, Scope: "ops", Subject: [32]byte{byte(i + 1)}, Count: 1}, false)
	}
	f.s.raise(proto.Alert{Rule: proto.RuleOffHours, Scope: "ops", Subject: [32]byte{1}, Count: 1}, false) // a repeat
	f.s.mu.Unlock()
	f.appendChain(2)
	i := f.toNextBatch()
	b := f.batchesFrom(i)[i]
	if len(b.Alerts) != proto.AlertBatchSlots || b.Carried != 2 || b.High != i || b.Alerts[0].Count != 2 {
		t.Fatalf("the full batch: %d alerts, carried %d, high %d (want %d), first %+v", len(b.Alerts), b.Carried, b.High, i, b.Alerts[0])
	}
	j := f.toNextBatch()
	if b := f.batchesFrom(j)[j]; len(b.Alerts) != 2 || b.Carried != 0 || b.High != j {
		t.Fatalf("the next batch: %+v", b)
	}
	if n := len(f.alertsOf(f.f1)); n != proto.AlertBatchSlots+2 {
		t.Fatalf("f1 holds %d alerts", n)
	}

	f.s.mu.Lock()
	for i := range maxAlertQueue + 3 {
		f.s.raise(proto.Alert{Rule: proto.RuleOffHours, Scope: "ops", Subject: [32]byte{byte(i), 1}, Count: 1}, false)
	}
	queued, over := len(f.s.alertQueue), f.s.alertOverflow[proto.RuleOffHours]
	f.s.mu.Unlock()
	if queued != maxAlertQueue || over != 3 {
		t.Fatalf("queue %d, overflow %d", queued, over)
	}
	k := f.toNextBatch()
	if b := f.batchesFrom(k)[k]; b.Overflow[proto.RuleOffHours] != 3 || len(b.Overflow) != 1 {
		t.Fatalf("the batch's overflow %v", b.Overflow)
	}
	f.s.FlushAlertsForTest()
	f.raise(proto.Alert{Rule: proto.RuleOffHours, Scope: "ops", Subject: [32]byte{0xff}, Count: 1}, false)
	k = f.toNextBatch()
	if b := f.batchesFrom(k)[k]; len(b.Overflow) != 0 {
		t.Fatalf("the overflow named, still recorded: %v", b.Overflow)
	}
	l := f.alertsOf(f.f1)
	if last := l[len(l)-1]; last.Note != overflowNote("", 3) {
		t.Fatalf("the next alert's note %q", last.Note)
	}
}

// TestDecoyAlertSurvivesCrash (P6-13 as amended): a crash between a decoy
// use's answer and its batch loses no alert: at load the server
// re-derives it from the use's record (a fetch, a request) past the last
// batch's High and sends it with the next batch, at the use's time. A use
// already sent in a batch, a use before the mark and an admin's use are
// not re-derived. The member's own fetch receipt still confirms after
// the restart (its fetch record is read back).
func TestDecoyAlertSurvivesCrash(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	if _, perr := f.getVersion(f.m2, baitItem); perr != nil { // before the mark: no alert
		t.Fatal(perr)
	}
	f.mark(baitItem, 1, true)
	f.newRequest(f.m2, baitItem)
	f.s.FlushAlertsForTest() // the request's alert is sent
	if l := f.decoyAlerts(f.f1); len(l) != 1 || l[0].Note != "request" {
		t.Fatalf("before the crash: %+v", l)
	}
	f.toNextBatch() // its High passes the request
	f.addMember(f.m3, "m3", "ops")
	at := f.clk.Now().Unix()
	vr, err := proto.UnmarshalVersionResp(f.ok(f.sess(f.m3), proto.TypeGetVersion, proto.GetVersion{ItemID: baitItem}.Marshal()))
	if err != nil || vr.Chain == 0 {
		t.Fatal(err)
	}
	f.clk.Add(time.Second)
	if _, perr := f.getVersion(f.m1, baitItem); perr != nil { // an admin of ops
		t.Fatal(perr)
	}
	f.clk.Add(time.Second)
	f.reopen() // the crash: the m3 fetch's alert was only queued

	f.s.mu.Lock()
	queued := slices.Clone(f.s.decoyQueue)
	f.s.mu.Unlock()
	if len(queued) != 1 || queued[0].a.Subject != kid(f.m3) || queued[0].a.Note != "version fetch" || queued[0].a.Time != at {
		t.Fatalf("re-derived %+v", queued)
	}
	i := f.toNextBatch()
	l := f.decoyAlerts(f.f1)
	if len(l) != 2 || l[1].Subject != kid(f.m3) || l[1].Chain != i || l[1].Time != at || l[1].Item != baitItem {
		t.Fatalf("after the restart: %+v", l)
	}
	if got := f.chainRead(f.sess(f.m3), vr.Chain); !slices.Equal(got, []uint64{vr.Chain}) {
		t.Fatalf("m3's fetched version record after the restart: %v", got)
	}
	f.reopen() // sent: not again
	f.s.mu.Lock()
	n := len(f.s.decoyQueue)
	f.s.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d alerts re-derived after their batch", n)
	}
}

// TestAlertSubjectAdminSeesNothing (P6-8 as amended): an admin who is the
// subject of a decoy alert (m3, an admin of eng and a member of ops,
// fetching ops's decoy) gets no mail, and the same chain growth at its
// fetch and at the batch as when it fetches a normal item.
func TestAlertSubjectAdminSeesNothing(t *testing.T) {
	f := decoyFx(t)
	f.addMember(f.m3, "m3", "ops")
	f.publish()
	f.putItem(baitItem, "ops", items.TierStandard)
	f.putItem(realItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	run := func(item [16]byte) ([]recShape, []recShape, int) {
		t.Helper()
		f.toNextBatch()
		n := f.s.ChainLen()
		if _, perr := f.getVersion(f.m3, item); perr != nil {
			t.Fatal(perr)
		}
		atFetch := f.shapes(n)
		n = f.s.ChainLen()
		f.toNextBatch()
		return atFetch, f.shapes(n), len(f.alertsOf(f.m3))
	}
	fb, bb, mb := run(baitItem)
	fr, br, mr := run(realItem)
	if !slices.Equal(fb, fr) || !slices.Equal(bb, br) || mb != 0 || mr != 0 {
		t.Fatalf("decoy: fetch %v batch %v mail %d; normal: fetch %v batch %v mail %d", fb, bb, mb, fr, br, mr)
	}
	if l := f.decoyAlerts(f.f1); len(l) != 1 || l[0].Subject != kid(f.m3) {
		t.Fatalf("decoy alerts %+v", l)
	}
}

// TestReceiptKindsReadAfterRestart (P6-6, P6-7 as amended): both receipt
// kinds a member keeps, its own audit event (PostAudit's index) and a
// version it fetched (GetVersion's index, the version record), are read
// by it before and after a restart, the version record proved by its
// fetch record rebuilt at load; another member of the scope that did not
// fetch the version reads neither.
func TestReceiptKindsReadAfterRestart(t *testing.T) {
	f := newFx(t)
	f.team()
	f.putItem([16]byte{0x71}, "ops", items.TierStandard)
	f.publishChain() // the version record co-signed before the fetch
	ib := f.ok(f.sess(f.m1), proto.TypePostAudit, proto.Blob{Data: wire.Sign(f.m1.Sign, proto.DomainAudit, []byte("e")).Marshal()}.Marshal())
	ev, err := proto.UnmarshalIndex(ib)
	if err != nil {
		t.Fatal(err)
	}
	vr, err := proto.UnmarshalVersionResp(f.ok(f.sess(f.m1), proto.TypeGetVersion, proto.GetVersion{ItemID: [16]byte{0x71}}.Marshal()))
	if err != nil {
		t.Fatal(err)
	}
	want := []uint64{vr.Chain, ev.Index}
	for _, restart := range []bool{false, true} {
		if restart {
			f.reopen()
		}
		if got := f.chainRead(f.sess(f.m1), want...); !slices.Equal(got, want) {
			t.Fatalf("restart %v: the member reads %v, want %v", restart, got, want)
		}
		if got := f.chainRead(f.sess(f.m2), want...); len(got) != 0 {
			t.Fatalf("restart %v: another member reads %v", restart, got)
		}
	}
}

// floodAlerts queues n alerts of rules 2 and 3 about id (an insider's
// off-hours and late uses), each distinct.
func (f *fx) floodAlerts(id [32]byte, n int) {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	for i := range n {
		f.s.raise(proto.Alert{Rule: proto.RuleOffHours + uint8(i%2), Scope: "ops", Subject: id, Count: 1, Note: fmt.Sprintf("use %d", i)}, false)
	}
}

// TestDecoyAlertNeverCrowdedOut (T8-8): an insider who fills the queue
// with 40 alerts of rules 2 and 3 and then uses a decoy cannot crowd its
// alert out: it goes first in the next batch, naming the member and the
// item, with the other rules' overflow recorded in the batch. Done again
// with a restart before the batch, the decoy alert is re-derived (the
// others are not, T8-6) and sent with the next batch.
func TestDecoyAlertNeverCrowdedOut(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	f.toNextBatch()
	f.floodAlerts(kid(f.m2), 40)
	if _, perr := f.getVersion(f.m2, baitItem); perr != nil {
		t.Fatal(perr)
	}
	i := f.toNextBatch()
	b := f.batchesFrom(i)[i]
	if len(b.Alerts) != 1+proto.AlertBatchSlots || b.Alerts[0].Rule != proto.RuleDecoy || b.Alerts[0].Subject != kid(f.m2) ||
		b.Alerts[0].Item != baitItem || b.Alerts[0].Chain != i {
		t.Fatalf("the batch after the flood: %+v", b.Alerts)
	}
	if b.Carried != maxAlertQueue-proto.AlertBatchSlots || b.Overflow[proto.RuleOffHours]+b.Overflow[proto.RuleLateUse] != 40-maxAlertQueue {
		t.Fatalf("carried %d, overflow %v", b.Carried, b.Overflow)
	}
	if l := f.decoyAlerts(f.f1); len(l) != 1 || l[0].Subject != kid(f.m2) || l[0].Item != baitItem {
		t.Fatalf("decoy alerts %+v", l)
	}

	f.s.FlushAlertsForTest()
	f.floodAlerts(kid(f.m2), 40)
	at := f.clk.Now().Unix()
	f.newRequest(f.m2, baitItem)
	f.reopen() // before the batch
	i = f.toNextBatch()
	b = f.batchesFrom(i)[i]
	if len(b.Alerts) != 1 || b.Alerts[0].Rule != proto.RuleDecoy || b.Alerts[0].Subject != kid(f.m2) || b.Alerts[0].Note != "request" ||
		b.Alerts[0].Time != at || b.High != i {
		t.Fatalf("the batch after the restart: %+v", b)
	}
	if l := f.decoyAlerts(f.f1); len(l) != 2 || l[1].Subject != kid(f.m2) || l[1].Chain != i {
		t.Fatalf("decoy alerts after the restart %+v", l)
	}
}

// TestDecoyQueueCarriesFirst (T8-8): decoy alerts past a batch's
// maxBatchDecoys (lowered to 8) wait, first in the next batch; in each
// batch they come before the other alerts; repeats of the same member and
// decoy coalesce, naming each use once; High stays at the earliest unsent
// decoy alert's record.
func TestDecoyQueueCarriesFirst(t *testing.T) {
	maxBatchDecoys = proto.AlertBatchSlots
	defer func() { maxBatchDecoys = proto.MaxBatchDecoys }()
	f := newFx(t)
	f.team()
	f.s.mu.Lock()
	src := uint64(len(f.s.chainLeaves))
	for i := range proto.AlertBatchSlots + 3 {
		f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i + 1)}, Item: [16]byte{7}, Count: 1, Note: "request"}, false)
	}
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{1}, Item: [16]byte{7}, Count: 1, Note: "version fetch"}, false)
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{1}, Item: [16]byte{7}, Count: 1, Note: "request"}, false)
	f.s.mu.Unlock()
	f.appendChain(2)
	f.floodAlerts([32]byte{0x99}, 3)
	i := f.toNextBatch()
	b := f.batchesFrom(i)[i]
	if len(b.Alerts) != 8+3 {
		t.Fatalf("the first batch holds %d alerts", len(b.Alerts))
	}
	for k, a := range b.Alerts {
		if (a.Rule == proto.RuleDecoy) != (k < 8) {
			t.Fatalf("alert %d is rule %d: decoy alerts not first", k, a.Rule)
		}
	}
	if b.Alerts[0].Count != 3 || b.Alerts[0].Note != "request, version fetch" || b.Carried != 3 || b.High != src {
		t.Fatalf("the first batch: first %+v, carried %d, high %d (want %d)", b.Alerts[0], b.Carried, b.High, src)
	}
	j := f.toNextBatch()
	b = f.batchesFrom(j)[j]
	if len(b.Alerts) != 3 || b.Alerts[2].Rule != proto.RuleDecoy || b.High != j {
		t.Fatalf("the next batch: %+v", b)
	}
}

// TestAlertBatchMailAfterUnlock (T8-9): at the batch instant the server,
// under s.mu, writes the batch and its record and mails nothing; the
// alerts are signed and mailed after s.mu is released, by tick's post.
func TestAlertBatchMailAfterUnlock(t *testing.T) {
	f := newFx(t)
	f.team()
	mailed := func() int {
		ms, _ := f.s.st.Mailbox(kid(f.f1), 0, 1<<20, 1<<30)
		n := 0
		for _, m := range ms {
			if m.Kind == proto.MailAlert {
				n++
			}
		}
		return n
	}
	f.s.mu.Lock()
	for i := range proto.AlertBatchSlots {
		f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i + 1)}, Count: 1}, false)
	}
	n := len(f.s.chainLeaves)
	f.s.alertBatch()
	grew, posted, under := len(f.s.chainLeaves)-n, len(f.s.post), mailed()
	post := f.s.post
	f.s.post = nil
	f.s.mu.Unlock()
	if grew != 1 || posted != 1 || under != 0 {
		t.Fatalf("under s.mu: %d records, %d posts, %d alerts mailed", grew, posted, under)
	}
	var held []bool
	alertBatchHook = func() {
		ok := f.s.mu.TryLock()
		if ok {
			f.s.mu.Unlock()
		}
		held = append(held, !ok)
	}
	defer func() { alertBatchHook = nil }()
	runPost(post)
	if mailed() != proto.AlertBatchSlots {
		t.Fatalf("%d alerts mailed after the unlock", mailed())
	}
	f.s.mu.Lock()
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{0x42}, Count: 1}, false)
	f.s.mu.Unlock()
	f.toNextBatch() // by tick
	if !slices.Equal(held, []bool{false, false}) || mailed() != proto.AlertBatchSlots+1 {
		t.Fatalf("s.mu held at delivery: %v; %d mailed", held, mailed())
	}
}

// TestAlertBatchFile (T8-10, T8-12 R2): the chain record holds only High,
// Carried and the digest of the batch, which the server keeps in its own
// file and reads back whole. A server whose latest batch file was changed
// or lost still starts, with that batch's Log unknown, and the team
// admins get an alert-batch-lost alert (no subject) naming it; once the
// file is restored, none.
func TestAlertBatchFile(t *testing.T) {
	f := newFx(t)
	f.team()
	f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{0x61}, Count: 1}, false)
	i := f.s.ChainLen() - 1
	f.s.mu.Lock()
	r, err := f.s.chainRecord(i)
	f.s.mu.Unlock()
	if err != nil || r.Kind != chain.KindAlertBatch {
		t.Fatalf("record %d: %v %v", i, r.Kind, err)
	}
	rec, err := proto.UnmarshalAlertBatchRecord(r.Body)
	body, berr := f.s.st.AlertBatch(i)
	if err != nil || berr != nil || rec.Digest != r.Digest {
		t.Fatalf("record %+v, file %v %v", rec, err, berr)
	}
	b, err := proto.UnmarshalAlertBatch(body)
	if err != nil || len(b.Alerts) != 1 || b.Alerts[0].Subject != [32]byte{0x61} || b.High != rec.High || b.Root() != rec.Digest {
		t.Fatalf("the batch file: %+v %v", b, err)
	}
	f.s.Close()
	var path string
	filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Base(filepath.Dir(p)) == "alertbatch" {
			if got, _ := os.ReadFile(p); bytes.Equal(got, body) {
				path = p
			}
		}
		return nil
	})
	if path == "" {
		t.Fatal("no batch file")
	}
	lost := func(what string) {
		t.Helper()
		f.open()
		f.s.mu.Lock()
		logOK, berr := f.s.chainIdx.batchLogOK, f.s.chainIdx.batchErr
		f.s.mu.Unlock()
		l := f.ruleAlerts(f.f1, proto.RuleAlertBatchLost)
		if logOK || berr == nil || len(l) != 1 || l[0].Subject != ([32]byte{}) || !strings.Contains(l[0].Note, fmt.Sprintf("alert batch %d", i)) {
			t.Fatalf("a %s batch file: log known %v, err %v, alerts %+v", what, logOK, berr, l)
		}
		if err := f.s.st.Ack(kid(f.f1), f.s.st.MailNext(kid(f.f1))); err != nil {
			t.Fatal(err)
		}
		f.s.Close()
	}
	b.High++
	if err := os.WriteFile(path, b.Marshal(), 0o600); err != nil {
		t.Fatal(err)
	}
	lost("changed")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	lost("lost")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	f.open()
	if l := f.ruleAlerts(f.f1, proto.RuleAlertBatchLost); len(l) != 0 || !f.s.chainIdx.batchLogOK {
		t.Fatalf("the restored file: %+v", l)
	}
}

// TestAlertBatchRemailedAfterCrash (T8-12 R5): a crash after a batch's
// record and before its mail (the post never ran) loses no alert: at
// load the latest batch has no delivered mark, so its alerts are mailed
// again and it is marked; the next restart mails nothing.
func TestAlertBatchRemailedAfterCrash(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.mu.Lock()
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{0x61}, Item: [16]byte{3}, Count: 1}, false)
	i := uint64(len(f.s.chainLeaves))
	f.s.alertBatch()
	f.s.post = nil // the crash
	f.s.mu.Unlock()
	if done, err := f.s.st.AlertBatchDelivered(i); err != nil || done {
		t.Fatalf("marked before its mail: %v %v", done, err)
	}
	if l := f.decoyAlerts(f.f1); len(l) != 0 {
		t.Fatalf("mailed: %+v", l)
	}
	f.reopen()
	if l := f.decoyAlerts(f.f1); len(l) != 1 || l[0].Chain != i || l[0].Subject != [32]byte{0x61} {
		t.Fatalf("after the restart: %+v", l)
	}
	if done, err := f.s.st.AlertBatchDelivered(i); err != nil || !done {
		t.Fatalf("not marked after the mail: %v %v", done, err)
	}
	f.reopen()
	if l := f.decoyAlerts(f.f1); len(l) != 1 {
		t.Fatalf("mailed again after its mark: %+v", l)
	}
	i = f.toNextBatch() // a batch mailed by its post is marked
	if done, err := f.s.st.AlertBatchDelivered(i); err != nil || !done {
		t.Fatalf("batch %d not marked: %v %v", i, done, err)
	}
}

// TestDecoyAlertsAllInOneBatch (T8-12 R4, R7): every waiting decoy alert
// goes in the next batch, past proto.AlertBatchSlots; a coalesced decoy
// alert keeps its first use's time and names its last in the note.
func TestDecoyAlertsAllInOneBatch(t *testing.T) {
	f := newFx(t)
	f.team()
	t0 := f.clk.Now().Unix()
	f.s.mu.Lock()
	for i := range 3 * proto.AlertBatchSlots {
		f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i + 1)}, Item: [16]byte{5}, Count: 1, Note: "request"}, false)
	}
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Time: t0 + 90, Scope: "ops", Subject: [32]byte{1}, Item: [16]byte{5}, Count: 1, Note: "request"}, false)
	f.s.mu.Unlock()
	i := f.toNextBatch()
	b := f.batchesFrom(i)[i]
	want := "request; last use " + time.Unix(t0+90, 0).UTC().Format(time.RFC3339)
	if len(b.Alerts) != 3*proto.AlertBatchSlots || b.Carried != 0 || b.Alerts[0].Time != t0 || b.Alerts[0].Count != 2 || b.Alerts[0].Note != want {
		t.Fatalf("%d alerts, carried %d, first %+v (want note %q)", len(b.Alerts), b.Carried, b.Alerts[0], want)
	}
	if n := len(f.decoyAlerts(f.f1)); n != 3*proto.AlertBatchSlots {
		t.Fatalf("f1 holds %d decoy alerts", n)
	}
}

// TestDecoyRederivedPromotedMember (N4): a member who uses a decoy and is
// made an admin of its scope before a crash that lost the alert is still
// alerted on at the restart: re-derivation judges admin status at the
// last batch's log size (from the roles history) as well as at load. An
// admin then and now (m1) is not.
func TestDecoyRederivedPromotedMember(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	f.mark(baitItem, 1, true)
	f.toNextBatch()
	f.newRequest(f.m2, baitItem)
	if _, perr := f.getVersion(f.m1, baitItem); perr != nil {
		t.Fatal(perr)
	}
	f.scopeAdmin(f.m2, "ops", true)
	f.reopen()
	f.s.mu.Lock()
	queued := slices.Clone(f.s.decoyQueue)
	f.s.mu.Unlock()
	if len(queued) != 1 || queued[0].a.Subject != kid(f.m2) || queued[0].a.Note != "request" {
		t.Fatalf("re-derived %+v", queued)
	}
}

// TestAlertBatchRootOutsideLock (T11-7, P6-8): at the batch instant the
// batch's commitment is built with s.mu released; a batch that changed
// while it was built (a record written meanwhile) is built again, and
// one that changes at every build is built the last time under s.mu.
// Every batch written matches its record, its alerts naming it.
func TestAlertBatchRootOutsideLock(t *testing.T) {
	f := newFx(t)
	f.team()
	for _, tc := range []struct {
		name   string
		writes int // records written by the hook, one a build
		builds int
	}{{"quiet", 0, 1}, {"one record meanwhile", 1, 2}, {"a record at every build", maxBatchBuilds, maxBatchBuilds}} {
		f.s.mu.Lock()
		f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: kid(f.m2), Item: [16]byte{0x5a}, Count: 1, Note: tc.name}, false)
		f.s.mu.Unlock()
		builds, writes := 0, tc.writes
		var held []bool
		alertBuildHook = func() {
			builds++
			ok := f.s.mu.TryLock()
			held = append(held, !ok)
			if !ok {
				return
			}
			if writes > 0 {
				writes--
				if _, perr := f.s.record(chain.Record{Kind: chain.KindEvent, Actor: kid(f.m2)}); perr != nil {
					t.Error(perr)
				}
			}
			f.s.mu.Unlock()
		}
		b := f.toNextBatch()
		alertBuildHook = nil
		if builds != tc.builds || slices.Contains(held, true) {
			t.Fatalf("%s: %d builds, want %d; s.mu held: %v", tc.name, builds, tc.builds, held)
		}
		ab, err := f.s.alertBatchOf(b)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(ab.Alerts) != 1 || ab.Alerts[0].Note != tc.name || ab.Alerts[0].Chain != b {
			t.Fatalf("%s: batch %d holds %+v", tc.name, b, ab.Alerts)
		}
	}
}

// TestHeadIntervalConfig (T12-1, T12-7): Config.HeadInterval, set by
// coffer-server's testhooks build only, replaces AlertBatchInterval as
// the batches' period and RepublishAfter as the heads'; zero keeps them.
func TestHeadIntervalConfig(t *testing.T) {
	f := newFx(t)
	f.team()
	now := f.clk.Now()
	if got := f.s.nextAlertBatch(now); got != now.Truncate(AlertBatchInterval).Add(AlertBatchInterval) {
		t.Fatalf("zero: next batch at %v", got)
	}
	f.s.mu.Lock()
	f.s.cfg.HeadInterval = 10 * time.Second
	f.s.alertBatchAt = f.s.nextAlertBatch(now)
	f.s.mu.Unlock()
	for range 3 {
		b := f.toNextBatch()
		f.s.mu.Lock()
		gap := f.s.alertBatchAt.Sub(f.clk.Now())
		f.s.mu.Unlock()
		if gap != 10*time.Second {
			t.Fatalf("after batch %d, the next is due in %v, want 10s", b, gap)
		}
	}
	// A head 10 s old is republished: a new candidate at the next tick.
	f.publish()
	f.s.mu.Lock()
	old := f.s.published.Head.Time
	f.s.mu.Unlock()
	f.s.tick(f.clk.Add(10 * time.Second))
	f.s.mu.Lock()
	cand := f.s.cand
	f.s.mu.Unlock()
	if cand == nil || cand.ch.Head.Time <= old {
		t.Fatalf("no new head candidate 10 s after the head of %d", old)
	}
	// At least a second, whatever the caller sets (review m-7).
	f.s.cfg.HeadInterval = time.Nanosecond
	if d := f.s.headInterval(); d != time.Second {
		t.Fatalf("a 1 ns head interval is %v, want 1s", d)
	}
}

// queuedDecoys is the decoy alerts waiting for their batch.
func (f *fx) queuedDecoys() []proto.Alert {
	f.s.mu.Lock()
	defer f.s.mu.Unlock()
	var out []proto.Alert
	for _, q := range f.s.decoyQueue {
		out = append(out, q.a)
	}
	return out
}

// TestDecoyBadReportRederived (final review M5): the decoy alert of a
// recorded bad re-wrap report (of a group grant made before its item was
// marked) is re-derived after a crash before its batch.
func TestDecoyBadReportRederived(t *testing.T) {
	f, ver, gk := groupFx(t, 1, true)
	id := f.groupGrant(ver, f.m1, gk, 0)
	f.markByFounders(gItem, 1, true)
	f.toNextBatch()
	f.ok(f.sess(f.m1), proto.TypeReportBad, reportBody(f.m1, proto.BadReport{What: proto.BadRewrap, Group: oncall, Grant: id, Signers: [][32]byte{kid(f.f1)}}))
	before := f.queuedDecoys()
	if len(before) != 1 || before[0].Note != "bad re-wrap report" || before[0].Subject != kid(f.m1) {
		t.Fatalf("queued at the report: %+v", before)
	}
	f.reopen() // the crash
	got := f.queuedDecoys()
	for i := range got {
		got[i].Chain = before[0].Chain // set anew by its batch
	}
	if !reflect.DeepEqual(got, before) {
		t.Fatalf("re-derived %+v, want %+v", got, before)
	}
}

// TestDecoyRederivedUnmarkFailed (final review M6): an unmark that was
// recorded but whose store write failed does not hold, so a use between
// the mark and its record is still re-derived after a crash; a use before
// the mark that holds is not.
func TestDecoyRederivedUnmarkFailed(t *testing.T) {
	f := decoyFx(t)
	f.putItem(baitItem, "ops", items.TierStandard)
	f.toNextBatch()
	if _, perr := f.getVersion(f.m2, baitItem); perr != nil { // before the mark
		t.Fatal(perr)
	}
	f.mark(baitItem, 1, true)
	f.newRequest(f.m2, baitItem)
	un := f.decoyAt(2, "ops", baitItem, false)
	f.wantResult(f.m1, un, false, 1)
	storeFail = func(op string) bool { return op == "put-setting" }
	defer func() { storeFail = nil }()
	n := f.s.ChainLen()
	f.wantRefused(f.f1, un, proto.CodeInternal)
	storeFail = nil
	if rs := f.chainRecs(n); len(rs) != 1 || rs[0].Kind != chain.KindSetting {
		t.Fatalf("records of the failed unmark: %+v", rs)
	}
	f.reopen() // the crash
	got := f.queuedDecoys()
	if len(got) != 1 || got[0].Note != "request" || got[0].Subject != kid(f.m2) {
		t.Fatalf("re-derived %+v, want the request's alert", got)
	}
}
