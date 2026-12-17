package server

import (
	"crypto/sha256"
	"slices"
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
		if len(r.Body) != proto.AlertBatchSize || r.Digest != sha256.Sum256(r.Body) || r.Actor != f.s.nodeID ||
			r.Subject != ([32]byte{}) || r.Scope != "" || r.Item != ([16]byte{}) || r.V != 0 {
			f.t.Fatalf("batch record %d: %+v", from+uint64(i), r)
		}
		b, err := proto.UnmarshalAlertBatch(r.Body)
		if err != nil {
			f.t.Fatal(err)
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
// and none to catch up after a gap. Every batch is AlertBatchSize bytes.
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
	waiting := len(f.s.alertQueue)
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

// TestAlertBatchCarries: past proto.AlertBatchSlots alerts, the rest
// wait for the next batch, counted in Carried; the batch's High is at
// most the earliest action they are about. A repeat of a waiting alert is
// counted in it; past maxAlertQueue an alert is counted in its rule's
// overflow, named by the next alert of the rule.
func TestAlertBatchCarries(t *testing.T) {
	f := newFx(t)
	f.team()
	f.s.mu.Lock()
	src := uint64(len(f.s.chainLeaves))
	for i := range proto.AlertBatchSlots + 2 {
		f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i + 1)}, Count: 1}, false)
	}
	f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{1}, Count: 1}, false) // a repeat
	f.s.mu.Unlock()
	f.appendChain(2) // records after the actions: High stays at src
	i := f.toNextBatch()
	b := f.batchesFrom(i)[i]
	if len(b.Alerts) != proto.AlertBatchSlots || b.Carried != 2 || b.High != src || b.Alerts[0].Count != 2 {
		t.Fatalf("the full batch: %d alerts, carried %d, high %d (want %d), first %+v", len(b.Alerts), b.Carried, b.High, src, b.Alerts[0])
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
		f.s.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{byte(i), 1}, Count: 1}, false)
	}
	queued, over := len(f.s.alertQueue), f.s.alertOverflow[proto.RuleDecoy]
	f.s.mu.Unlock()
	if queued != maxAlertQueue || over != 3 {
		t.Fatalf("queue %d, overflow %d", queued, over)
	}
	f.s.FlushAlertsForTest()
	f.raise(proto.Alert{Rule: proto.RuleDecoy, Scope: "ops", Subject: [32]byte{0xff}, Count: 1}, false)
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
	queued := slices.Clone(f.s.alertQueue)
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
	n := len(f.s.alertQueue)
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
