package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	itemA = "0123456789abcdef0123456789abcdef"
	itemB = "fedcba9876543210fedcba9876543210"
)

var keyX = bytes.Repeat([]byte{9}, 32) // another vault's log key

func use(id, name, action string) Event {
	return Event{Kind: KindReveal, Item: name, ItemID: id, Decision: "allow", Field: "password", Action: action}
}

// appendAll opens the log at p, appends evs under key (nil: unkeyed) and
// returns the newest keyed head.
func appendAll(t *testing.T, p string, key []byte, evs ...Event) (uint64, []byte) {
	t.Helper()
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var seq uint64
	var mac []byte
	for _, e := range evs {
		if key == nil {
			if err := l.AppendLocked(e); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if seq, mac, err = l.Append(key, e); err != nil {
			t.Fatal(err)
		}
	}
	return seq, mac
}

func history(t *testing.T, p string, keys [][]byte, hs uint64, hm []byte, id string) History {
	t.Helper()
	h, err := ItemHistory(p, vid, keys, hs, hm, id, time.Time{}, 0)
	if err != nil {
		t.Fatalf("ItemHistory: %v", err)
	}
	if h.ItemID != id {
		t.Fatalf("ItemID %q", h.ItemID)
	}
	return h
}

// shape renders records as "source|gap" or "source|kind/action/item".
func shape(h History) []string {
	var out []string
	for _, r := range h.Records {
		if r.Event == nil {
			out = append(out, r.Source+"|"+r.Gap)
			continue
		}
		out = append(out, r.Source+"|"+r.Event.Kind+"/"+r.Event.Action+"/"+r.Event.Item)
	}
	return out
}

func wantShape(t *testing.T, h History, want ...string) {
	t.Helper()
	if got := shape(h); !reflect.DeepEqual(got, want) {
		t.Fatalf("history:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339) }

var created = Event{Kind: KindEnroll, Item: "vault created", Decision: "init"}

// History is keyed by item ID, so a rename keeps one history; other items
// and the log's own bookkeeping entries are not in it.
func TestHistoryFiltersByItemID(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created,
		Event{Kind: KindPut, Item: "web", ItemID: itemA, Action: ActionPut},
		use(itemA, "web", ActionReveal),
		use(itemB, "other", ActionReveal),
		Event{Kind: KindPut, Item: "web2", ItemID: itemA, Action: ActionPut, Method: "rename"},
		use(itemA, "web2", ActionCopy),
		Event{Kind: KindDelete, Item: "web2", ItemID: itemA, Action: ActionDelete})
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	wantShape(t, h,
		"audit.log|put/put/web", "audit.log|reveal/reveal/web", "audit.log|put/put/web2",
		"audit.log|reveal/copy/web2", "audit.log|delete/delete/web2")
	for _, r := range h.Records {
		if r.Time.IsZero() || !r.Time.Equal(r.Event.Time) {
			t.Fatalf("record time %v, event time %v", r.Time, r.Event.Time)
		}
	}
	if h.Truncated {
		t.Fatal("truncated")
	}
	if _, err := ItemHistory(p, vid, [][]byte{key1}, hs, hm, "", time.Time{}, 0); err == nil {
		t.Fatal("empty item id accepted")
	}
}

// A log-recovered / log-quarantined entry carries a SHA-256 in ItemID: it
// is never an item's history even if asked for by that value.
func TestHistoryIgnoresLogBookkeeping(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	appendAll(t, p, key1, created)
	np, err := Quarantine(p)
	if err != nil {
		t.Fatal(err)
	}
	sha := fileSHA(t, np)
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	hs, hm, err := l.Rebase([][]byte{key1}, 0, nil)
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	h := history(t, p, [][]byte{key1}, hs, hm, sha)
	for _, r := range h.Records {
		if r.Event != nil {
			t.Fatalf("bookkeeping entry in history: %+v", r.Event)
		}
	}
}

func TestHistoryTamperedLogReported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal), use(itemA, "web", ActionCopy))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, bytes.Replace(b, []byte(`"action":"copy"`), []byte(`"action":"cop9"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := ItemHistory(p, vid, [][]byte{key1}, hs, hm, itemA, time.Time{}, 0)
	if !errors.Is(err, ErrTampered) || len(h.Records) != 0 {
		t.Fatalf("tampered: %+v, %v", h, err)
	}
	// Truncation (the head entry gone) as well.
	if err := os.WriteFile(p, b[:bytes.LastIndexByte(b[:len(b)-1], '\n')+1], 0o600); err != nil {
		t.Fatal(err)
	}
	h, err = ItemHistory(p, vid, [][]byte{key1}, hs, hm, itemA, time.Time{}, 0)
	if !errors.Is(err, ErrTampered) || len(h.Records) != 0 {
		t.Fatalf("truncated: %+v, %v", h, err)
	}
}

// quarantineRebase quarantines the log at p and rebases the fresh log on
// head (hs, hm) under keys; it returns the quarantined file and new head.
func quarantineRebase(t *testing.T, p string, keys [][]byte, hs uint64, hm []byte) (string, uint64, []byte) {
	t.Helper()
	np, err := Quarantine(p)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	seq, mac, err := l.Rebase(keys, hs, hm)
	if err != nil {
		t.Fatal(err)
	}
	return np, seq, mac
}

// A quarantined file that verifies against the old head recorded by the
// log-rebased entry is shown, labelled with its name, before the current
// log's gap marker.
func TestHistoryQuarantinedIncludedAndLabelled(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	np, hs, hm := quarantineRebase(t, p, [][]byte{key1}, hs, hm)
	qs, qm := appendAll(t, p, key1, use(itemA, "web", ActionCopy))
	if qs == 0 {
		t.Fatal("no head")
	}
	hs, hm = qs, qm
	name := filepath.Base(np)
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	q := entries(t, p)[0]
	wantShape(t, h,
		name+"|reveal/reveal/web",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+name,
		"audit.log|reveal/copy/web")
	if !h.Records[1].Time.Equal(q.Time) {
		t.Fatalf("gap time %v, want %v", h.Records[1].Time, q.Time)
	}
}

// A quarantined file that does not verify against the old head gives one
// "does not verify" marker and none of its entries.
func TestHistoryQuarantinedNotVerifying(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal), use(itemA, "web", ActionCopy))
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, bytes.Replace(b, []byte(`"item":"web"`), []byte(`"item":"wex"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	np, hs, hm := quarantineRebase(t, p, [][]byte{key1}, hs, hm)
	hs, hm = appendAll(t, p, key1, use(itemA, "web", ActionCopy))
	name := filepath.Base(np)
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	q := entries(t, p)[0]
	wantShape(t, h,
		name+"|"+name+": does not verify (seq 2: MAC mismatch); its entries are not shown",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+name,
		"audit.log|reveal/copy/web")
	if !h.Records[0].Time.IsZero() {
		t.Fatalf("unverified side log gave a time: %v", h.Records[0].Time)
	}

	// Truncated before the quarantine: chain and MAC still verify, the old
	// head (recorded by the rebase) does not.
	p = filepath.Join(t.TempDir(), "audit.log")
	hs, hm = appendAll(t, p, key1, created, use(itemA, "web", ActionReveal), use(itemA, "web", ActionCopy))
	ls := lines(t, p)
	writeLines(t, p, ls[:len(ls)-1])
	np, hs, hm = quarantineRebase(t, p, [][]byte{key1}, hs, hm)
	name = filepath.Base(np)
	h = history(t, p, [][]byte{key1}, hs, hm, itemA)
	q = entries(t, p)[0]
	wantShape(t, h,
		name+"|"+name+": does not verify (seq 3: head entry missing (log truncated)); its entries are not shown",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+name)
}

// The quarantined file named by the rebase is gone.
func TestHistoryQuarantinedMissing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	np, hs, hm := quarantineRebase(t, p, [][]byte{key1}, hs, hm)
	if err := os.Remove(np); err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(np)
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	q := entries(t, p)[0]
	wantShape(t, h,
		"audit.log|earlier history was in "+name+", which is not here",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+name)
}

// A side log written before two rekeys ends on the oldest key: it still
// verifies (rotations in it are checked, the end key is not) and is shown.
func TestHistoryQuarantinedBeforeRekey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	np, _, _ := quarantineRebase(t, p, [][]byte{key1}, hs, hm)
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.RotateKey(key1, key2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.RotateKey(key2, key3); err != nil {
		t.Fatal(err)
	}
	hs, hm, err = l.Append(key3, use(itemA, "web", ActionCopy))
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{key1, key2, key3}
	if err := Verify(np, vid, keys, 0, nil); err == nil {
		t.Fatal("precondition: the side log should fail the end-key rule of Verify")
	}
	name := filepath.Base(np)
	h := history(t, p, keys, hs, hm, itemA)
	q := entries(t, p)[0]
	wantShape(t, h,
		name+"|reveal/reveal/web",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+name,
		"audit.log|reveal/copy/web")
}

func TestHistoryGapAfterRestoreGenesis(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, Event{Kind: KindRestore, Item: "b.coffer"}, use(itemA, "web", ActionReveal))
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	wantShape(t, h,
		"audit.log|log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from",
		"audit.log|reveal/reveal/web")
	if want := entries(t, p)[0].Time; !h.Records[0].Time.Equal(want) {
		t.Fatalf("gap time %v, want %v", h.Records[0].Time, want)
	}
}

const adopted = "vault adopted from another machine (device transfer); earlier history is in that machine's log, not reachable from here"

func TestHistoryGapAfterEnrollComplete(t *testing.T) {
	// A new machine: the log starts with enroll-complete.
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, Event{Kind: KindEnrollComplete, Item: "device x"}, use(itemA, "web", ActionReveal))
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA), "audit.log|"+adopted, "audit.log|reveal/reveal/web")

	// A machine with a leftover log (another vault's): it is quarantined
	// (entry 1 log-quarantined, entry 2 enroll-complete). The adoption is
	// the gap; the leftover is another vault's and is skipped.
	p = filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, keyX, created, use(itemA, "web", ActionCopy))
	if _, err := Quarantine(p); err != nil {
		t.Fatal(err)
	}
	hs, hm = appendAll(t, p, key1, Event{Kind: KindEnrollComplete, Item: "device x"}, use(itemA, "web", ActionReveal))
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA), "audit.log|"+adopted, "audit.log|reveal/reveal/web")
}

func TestHistoryGapOtherStarts(t *testing.T) {
	// Created here: no gap.
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA), "audit.log|reveal/reveal/web")
	// Any other first entry.
	p = filepath.Join(t.TempDir(), "audit.log")
	hs, hm = appendAll(t, p, key1, use(itemA, "web", ActionReveal))
	first := entries(t, p)[0].Time
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		"audit.log|history before "+rfc(first)+" is not in this log", "audit.log|reveal/reveal/web")
	// An empty log: nothing.
	p = filepath.Join(t.TempDir(), "audit.log")
	wantShape(t, history(t, p, [][]byte{key1}, 0, nil, itemA))
}

// Another vault's side logs (no entry keyed by this vault) are skipped
// without a marker.
func TestHistoryOtherVaultSideLogSkipped(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	for _, suf := range []string{".tampered-20260101T000000.000000000Z", ".previous-20260101T000000.000000000Z", ".before-restore-20260101T000000.000000000Z"} {
		appendAll(t, p+suf, keyX, created, use(itemA, "web", ActionCopy))
	}
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA), "audit.log|reveal/reveal/web")
}

// movedAside moves the log at p aside as p.<label>-<ts> and returns its
// name and SHA-256 (as the CLI does for init and restore).
func movedAside(t *testing.T, p, label, ts string) (string, string) {
	t.Helper()
	np := p + "." + label + "-" + ts
	if err := os.Rename(p, np); err != nil {
		t.Fatal(err)
	}
	return filepath.Base(np), fileSHA(t, np)
}

// P5: a moved-aside log of this vault whose SHA-256 is recorded in the
// current log (restore entry) is shown; a later truncation of it breaks
// the anchor, and then none of its entries are shown.
func TestHistoryBeforeRestoreAnchored(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal), use(itemA, "web", ActionCopy))
	name, sha := movedAside(t, p, "before-restore", "20260101T000000.000000000Z")
	hs, hm := appendAll(t, p, key1,
		Event{Kind: KindRestore, Item: "b.coffer", Key: MovedAsideText(name, sha)}, use(itemA, "web", ActionExport))
	restore := "log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from"
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|reveal/reveal/web", name+"|reveal/copy/web", "audit.log|"+restore, "audit.log|reveal/export/web")

	// Truncated: the last entry cut off (keyed entries remain, so it is
	// still recognised as this vault's).
	sp := filepath.Join(filepath.Dir(p), name)
	ls := lines(t, sp)
	writeLines(t, sp, ls[:len(ls)-1])
	if ok, err := KeyedBy(sp, [][]byte{key1}); !ok || err != nil {
		t.Fatalf("precondition: truncated side log not keyed by the vault: %v %v", ok, err)
	}
	if err := Verify(sp, vid, [][]byte{key1}, 0, nil); err != nil {
		t.Fatalf("precondition: the truncated side log still verifies chain and MAC: %v", err)
	}
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|"+name+": its content does not match the SHA-256 the current log records for it; its entries are not shown",
		"audit.log|"+restore, "audit.log|reveal/export/web")
}

// Init's previous-* move-aside (enroll entry Key) anchors the same way.
func TestHistoryPreviousAnchoredByEnroll(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	name, sha := movedAside(t, p, "previous", "20260101T000000.000000000Z")
	ev := created
	ev.Key = MovedAsideText(name, sha)
	hs, hm := appendAll(t, p, key1, ev, use(itemA, "web", ActionCopy))
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA), name+"|reveal/reveal/web", "audit.log|reveal/copy/web")
}

// A side log of this vault that nothing in the current log records is not
// shown, even if it verifies; nor is one recorded only by an unkeyed tail
// entry (which anyone can append).
func TestHistoryUnanchoredSideLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	name, sha := movedAside(t, p, "tampered", "20260101T000000.000000000Z")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionCopy))
	appendAll(t, p, nil, Event{Kind: KindRestore, Key: MovedAsideText(name, sha)})
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|side log is not anchored by the current log; its tail cannot be verified", "audit.log|reveal/copy/web")
	// Sealed by a later keyed entry, the unkeyed entry is still no anchor.
	hs, hm = appendAll(t, p, key1, Event{Kind: KindSeal})
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|side log is not anchored by the current log; its tail cannot be verified", "audit.log|reveal/copy/web")
}

// A forged unkeyed restore entry that starts the log creates no anchor.
func TestHistoryForgedUnkeyedStartNoAnchor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	name, sha := movedAside(t, p, "before-restore", "20260101T000000.000000000Z")
	appendAll(t, p, nil, Event{Kind: KindRestore, Item: "b.coffer", Key: MovedAsideText(name, sha)})
	hs, hm := appendAll(t, p, key1, use(itemA, "web", ActionCopy))
	restore := "log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from"
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|"+gapUnanchored, "audit.log|"+restore, "audit.log|reveal/copy/web")
}

// A keyed restore or enroll entry that does not start the log anchors
// nothing.
func TestHistoryMidLogAnchorIgnored(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	name, sha := movedAside(t, p, "previous", "20260101T000000.000000000Z")
	ev := created
	ev.Key = MovedAsideText(name, sha)
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionCopy), ev,
		Event{Kind: KindRestore, Key: MovedAsideText(name, sha)})
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA), name+"|"+gapUnanchored, "audit.log|reveal/copy/web")
}

// Entries after the last keyed entry are covered by no key: they come
// after a gap marker, flagged Unverified, in the current log and in side
// logs. A later seal protects them from edits but does not make them
// verified (FR-1): they move behind the sealed marker, still Unverified.
func TestHistoryUnsealedTailFlagged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	appendAll(t, p, nil, denied(itemA, ActionCopy))
	name, sha := movedAside(t, p, "previous", "20260101T000000.000000000Z")
	ev := created
	ev.Key = MovedAsideText(name, sha)
	hs, hm := appendAll(t, p, key1, ev, use(itemA, "web", ActionExport))
	appendAll(t, p, nil, denied(itemA, ActionTOTP), denied(itemB, ActionTOTP), denied(itemA, ActionReveal))
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	wantShape(t, h,
		name+"|reveal/reveal/web",
		name+"|1 of this item's entries after seq 2 is not sealed by the log key and cannot be verified",
		name+"|denied/copy/web",
		"audit.log|reveal/export/web",
		"audit.log|2 of this item's entries after seq 2 are not sealed by the log key and cannot be verified",
		"audit.log|denied/totp/web",
		"audit.log|denied/reveal/web")
	for i, r := range h.Records {
		want := i == 2 || i == 5 || i == 6
		if r.Unverified != want {
			t.Fatalf("record %d unverified=%v: %+v", i, r.Unverified, r)
		}
	}
	raw, err := json.Marshal(h)
	if err != nil || bytes.Count(raw, []byte(`"unverified":true`)) != 3 {
		t.Fatalf("encoding: %s %v", raw, err)
	}
	// Sealed by a keyed entry, they are still not verified (FR-1).
	hs, hm = appendAll(t, p, key1, Event{Kind: KindSeal})
	h = history(t, p, [][]byte{key1}, hs, hm, itemA)
	wantShape(t, h,
		name+"|reveal/reveal/web",
		name+"|1 of this item's entries after seq 2 is not sealed by the log key and cannot be verified",
		name+"|denied/copy/web",
		"audit.log|reveal/export/web",
		"audit.log|2 of this item's entries up to seq 6 were written without the log key (refusals, or while the "+
			"vault was locked): sealed against later edits, but who wrote them cannot be verified",
		"audit.log|denied/totp/web",
		"audit.log|denied/reveal/web")
	for _, r := range h.Records[5:] {
		if !r.Unverified || !r.Sealed || r.Event == nil {
			t.Fatalf("after the seal: %+v", r)
		}
	}
}

func TestHistorySinceLimit(t *testing.T) {
	saved := syncFile
	syncFile = func(*os.File) error { return nil }
	t.Cleanup(func() { syncFile = saved })
	p := filepath.Join(t.TempDir(), "audit.log")
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	evs := []Event{{Kind: KindRestore, Item: "b.coffer", Time: t0}}
	for i := 0; i < 1100; i++ {
		e := use(itemA, "web", ActionReveal)
		e.Time = t0.Add(time.Duration(i+1) * time.Minute)
		evs = append(evs, e)
	}
	hs, hm := appendAll(t, p, key1, evs...)
	keys := [][]byte{key1}
	get := func(since time.Time, limit int) History {
		t.Helper()
		h, err := ItemHistory(p, vid, keys, hs, hm, itemA, since, limit)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	count := func(h History) (gaps, events int) {
		for _, r := range h.Records {
			if r.Event == nil {
				gaps++
			} else {
				events++
			}
		}
		return
	}
	// Default 100: the newest, and the gap marker kept.
	h := get(time.Time{}, 0)
	if g, n := count(h); g != 1 || n != DefaultHistoryLimit || !h.Truncated || h.Records[0].Event != nil {
		t.Fatalf("default: %d gaps, %d events, truncated %v", g, n, h.Truncated)
	}
	if last := h.Records[len(h.Records)-1].Event; !last.Time.Equal(t0.Add(1100 * time.Minute)) {
		t.Fatalf("newest event not kept: %v", last.Time)
	}
	if first := h.Records[1].Event; !first.Time.Equal(t0.Add(1001 * time.Minute)) {
		t.Fatalf("oldest kept %v", first.Time)
	}
	// At most 1000.
	if g, n := count(get(time.Time{}, 5000)); g != 1 || n != MaxHistoryLimit {
		t.Fatalf("cap: %d gaps, %d events", g, n)
	}
	// since: events at or after it; the gap marker is still kept.
	h = get(t0.Add(1095*time.Minute), 0)
	if g, n := count(h); g != 1 || n != 6 || h.Truncated {
		t.Fatalf("since: %d gaps, %d events, truncated %v", g, n, h.Truncated)
	}
	h = get(t0.Add(2000*time.Minute), 3)
	if g, n := count(h); g != 1 || n != 0 || h.Truncated {
		t.Fatalf("since after all: %d gaps, %d events", g, n)
	}
	// since and limit together.
	h = get(t0.Add(1095*time.Minute), 2)
	if g, n := count(h); g != 1 || n != 2 || !h.Truncated || !h.Records[2].Event.Time.Equal(t0.Add(1100*time.Minute)) {
		t.Fatalf("since+limit: %d gaps, %d events, truncated %v", g, n, h.Truncated)
	}
}

// Side logs come first, ordered by their first entry's time.
func TestHistorySideLogOrder(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(e Event, d time.Duration) Event { e.Time = t0.Add(d); return e }
	// The newer log gets the name that sorts first (previous-* <
	// tampered-*): it is anchored by the restore that starts the rebased
	// log, the older one is the quarantined file.
	appendAll(t, p, key1, at(created, time.Hour), at(use(itemA, "web", ActionCopy), time.Hour+time.Second))
	newer, sha := movedAside(t, p, "previous", "20260101T010000.000000000Z")
	hs, hm := appendAll(t, p, key1, at(created, 0), at(use(itemA, "web", ActionReveal), time.Second))
	np, _, _ := quarantineRebase(t, p, [][]byte{key1}, hs, hm)
	hs, hm = appendAll(t, p, key1, Event{Kind: KindRestore, Key: MovedAsideText(newer, sha)})
	older := filepath.Base(np)
	q := entries(t, p)[0]
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		older+"|reveal/reveal/web", newer+"|reveal/copy/web",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+older)
}

func TestSideLogs(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	for _, n := range []string{
		"audit.log.tampered-2", "audit.log.previous-1", "audit.log.before-restore-3",
		"audit.log", "audit.log.replaced-1", "audit.logx", "other.log.tampered-1", "audit.log.tampered",
	} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "audit.log.previous-9"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := SideLogs(p)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, g := range got {
		if filepath.Dir(g) != dir {
			t.Fatalf("not a path in the log's directory: %s", g)
		}
		names = append(names, filepath.Base(g))
	}
	want := []string{"audit.log.before-restore-3", "audit.log.previous-1", "audit.log.tampered-2"}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("SideLogs = %v, want %v", names, want)
	}
}

func TestMovedAsideTextRoundTrip(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	n, s, ok := parseMovedAside(MovedAsideText("audit.log.previous-x", sha))
	if !ok || n != "audit.log.previous-x" || s != sha {
		t.Fatalf("parse: %q %q %v", n, s, ok)
	}
	for _, bad := range []string{
		"", "previous audit.log moved aside to x (sha256 abc)",
		"previous audit.log moved aside to  (sha256 " + sha + ")",
		"previous audit.log moved aside to x (sha256 " + strings.ToUpper(sha) + ")",
		"previous audit.log moved aside to x (sha256 " + sha + ") ",
		"xprevious audit.log moved aside to x (sha256 " + sha + ")",
	} {
		if _, _, ok := parseMovedAside(bad); ok {
			t.Fatalf("parsed %q", bad)
		}
	}
}

// The file named by the rebase, replaced by another log, is reported (its
// SHA-256 is compared first), not skipped; and one that was another
// vault's log when it was quarantined is reported too.
func TestHistoryQuarantinedReplaced(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	np, hs, hm := quarantineRebase(t, p, [][]byte{key1}, hs, hm)
	if err := os.Remove(np); err != nil {
		t.Fatal(err)
	}
	appendAll(t, np, keyX, created, use(itemA, "web", ActionReveal))
	name := filepath.Base(np)
	q := entries(t, p)[0]
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|"+name+": its content does not match the SHA-256 the current log records for it; its entries are not shown",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+name)

	p = filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, keyX, created, use(itemA, "web", ActionReveal))
	np, hs, hm = quarantineRebase(t, p, [][]byte{key1}, 0, nil)
	name = filepath.Base(np)
	q = entries(t, p)[0]
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|"+name+": does not verify (no entry verifies under this vault's keys); its entries are not shown",
		"audit.log|log quarantined at "+rfc(q.Time)+"; earlier history is in "+name)
}

// An anchor names one file: a byte-for-byte copy of an anchored side log
// under another name is not anchored.
func TestHistoryAnchorCopyNotShown(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	name, sha := movedAside(t, p, "before-restore", "20260101T000000.000000000Z")
	b, err := os.ReadFile(filepath.Join(filepath.Dir(p), name))
	if err != nil {
		t.Fatal(err)
	}
	cp := "audit.log.previous-20260101T000000.000000000Z"
	if err := os.WriteFile(filepath.Join(filepath.Dir(p), cp), b, 0o600); err != nil {
		t.Fatal(err)
	}
	hs, hm := appendAll(t, p, key1, Event{Kind: KindRestore, Item: "b.coffer", Key: MovedAsideText(name, sha)})
	restore := "log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from"
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		cp+"|"+gapUnanchored, name+"|reveal/reveal/web", "audit.log|"+restore)
}

const restoreGap = "log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from"

// anchoredBeforeRestore writes an old log of this vault, moves it aside
// as before-restore and starts the current log with the restore entry
// anchoring it. It returns the side file's path and the head.
func anchoredBeforeRestore(t *testing.T, p string) (string, uint64, []byte) {
	t.Helper()
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	name, sha := movedAside(t, p, "before-restore", "20260101T000000.000000000Z")
	hs, hm := appendAll(t, p, key1, Event{Kind: KindRestore, Item: "b.coffer", Key: MovedAsideText(name, sha)})
	return filepath.Join(filepath.Dir(p), name), hs, hm
}

// M-0: an anchored file that is gone, or that is not what the current log
// recorded (another vault's log, an all-unkeyed log), is named by a marker.
func TestHistoryAnchoredFileMissingOrSwapped(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	sp, hs, hm := anchoredBeforeRestore(t, p)
	name := filepath.Base(sp)
	keys := [][]byte{key1}
	wantShape(t, history(t, p, keys, hs, hm, itemA), name+"|reveal/reveal/web", "audit.log|"+restoreGap)

	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}
	wantShape(t, history(t, p, keys, hs, hm, itemA),
		"audit.log|the moved-aside log "+name+", recorded by the current log, is not here", "audit.log|"+restoreGap)

	mismatch := name + "|" + name + ": its content does not match the SHA-256 the current log records for it; its entries are not shown"
	appendAll(t, sp, keyX, created, use(itemA, "web", ActionReveal)) // another vault's
	wantShape(t, history(t, p, keys, hs, hm, itemA), mismatch, "audit.log|"+restoreGap)

	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}
	appendAll(t, sp, nil, created, use(itemA, "web", ActionReveal)) // no keyed entry at all
	wantShape(t, history(t, p, keys, hs, hm, itemA), mismatch, "audit.log|"+restoreGap)
}

func setMaxSide(t *testing.T, n int64) {
	t.Helper()
	saved := maxSideLogBytes
	maxSideLogBytes = n
	t.Cleanup(func() { maxSideLogBytes = saved })
}

// I-1: a side log over the size bound is not read: anchored, it gets a
// "does not verify" marker; unanchored, it is counted as unanchored even
// if it is another vault's (it cannot be classified without reading it).
func TestHistorySideLogTooLarge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	sp, hs, hm := anchoredBeforeRestore(t, p)
	name := filepath.Base(sp)
	fi, err := os.Stat(sp)
	if err != nil {
		t.Fatal(err)
	}
	setMaxSide(t, fi.Size()) // exactly at the bound: read
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA), name+"|reveal/reveal/web", "audit.log|"+restoreGap)
	setMaxSide(t, fi.Size()-1)
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		name+"|"+name+fmt.Sprintf(": does not verify (larger than %d bytes); its entries are not shown", fi.Size()-1),
		"audit.log|"+restoreGap)

	foreign := p + ".tampered-x"
	// Larger than sp whatever the timestamps' lengths (they vary).
	appendAll(t, foreign, keyX, created, use(itemA, "web", ActionReveal), use(itemA, "web", ActionReveal))
	setMaxSide(t, fi.Size()-1)
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	if h.Records[0].Source != filepath.Base(foreign) || h.Records[0].Gap != gapUnanchored {
		t.Fatalf("large foreign file: %v", shape(h))
	}
	setMaxSide(t, 1<<20)
	if h := history(t, p, [][]byte{key1}, hs, hm, itemA); len(h.Records) != 2 {
		t.Fatalf("small foreign file not skipped: %v", shape(h))
	}
}

// I-1: openSide refuses what is not a regular file.
func TestOpenSideRefusesNonRegular(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, err := openSide(target); err != nil {
		t.Fatalf("regular file refused: %v", err)
	} else {
		f.Close()
	}
	if _, err := openSide(dir); !errors.Is(err, errNotRegular) {
		t.Fatalf("directory: %v", err)
	}
	link := filepath.Join(dir, "audit.log.tampered-link")
	if err := os.Symlink(target, link); err != nil {
		t.Logf("symlinks not available here (%v); symlink case not run", err)
		return
	}
	if _, err := openSide(link); !errors.Is(err, errNotRegular) {
		t.Fatalf("symlink: %v", err)
	}
	// History reports it as unanchored (ReadDir lists it as a symlink:
	// SideLogs leaves it out) rather than following it.
	if sides, _ := SideLogs(filepath.Join(dir, "audit.log")); len(sides) != 0 {
		t.Fatalf("SideLogs listed %v", sides)
	}
}

// M-1: unverified entries never push verified events out of the answer.
func TestHistoryUnverifiedDoNotPushOut(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	var evs []Event
	for i := 0; i < 5; i++ {
		evs = append(evs, use(itemA, "web", ActionReveal))
	}
	hs, hm := appendAll(t, p, key1, append([]Event{created}, evs...)...)
	var forged []Event
	for i := 0; i < 10; i++ {
		forged = append(forged, denied(itemA, ActionCopy))
	}
	appendAll(t, p, nil, forged...)
	h, err := ItemHistory(p, vid, [][]byte{key1}, hs, hm, itemA, time.Time{}, 3)
	if err != nil {
		t.Fatal(err)
	}
	var v, u []uint64
	for _, r := range h.Records {
		switch {
		case r.Event == nil:
		case r.Unverified:
			u = append(u, r.Event.Seq)
		default:
			v = append(v, r.Event.Seq)
		}
	}
	if !reflect.DeepEqual(v, []uint64{4, 5, 6}) || !reflect.DeepEqual(u, []uint64{14, 15, 16}) || !h.Truncated {
		t.Fatalf("verified %v, unverified %v, truncated %v", v, u, h.Truncated)
	}
	if h.Records[3].Gap != "10 of this item's entries after seq 6 are not sealed by the log key and cannot be verified" {
		t.Fatalf("marker %q", h.Records[3].Gap)
	}
}

// M-2: many planted unanchored side logs make one marker; another vault's
// are still skipped.
func TestHistoryManyUnanchoredCollapsed(t *testing.T) {
	saved := syncFile
	syncFile = func(*os.File) error { return nil }
	t.Cleanup(func() { syncFile = saved })
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if err := os.WriteFile(fmt.Sprintf("%s.tampered-%03d", p, i), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	appendAll(t, p+".previous-foreign", keyX, created)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionCopy))
	wantShape(t, history(t, p, [][]byte{key1}, hs, hm, itemA),
		"audit.log|200 side logs are not anchored by the current log; their tails cannot be verified and their entries are not shown (the first: audit.log.tampered-000)",
		"audit.log|reveal/copy/web")
}

// FR-7: a marker counts every unverified entry of the item, not only the
// MaxHistoryLimit kept.
func TestHistoryUnverifiedCountExact(t *testing.T) {
	saved := syncFile
	syncFile = func(*os.File) error { return nil }
	t.Cleanup(func() { syncFile = saved })
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created)
	var evs []Event
	for i := 0; i < MaxHistoryLimit+100; i++ {
		evs = append(evs, denied(itemA, ActionReveal))
	}
	appendAll(t, p, nil, evs...)
	h, err := ItemHistory(p, vid, [][]byte{key1}, hs, hm, itemA, time.Time{}, MaxHistoryLimit)
	if err != nil {
		t.Fatal(err)
	}
	if want := "1100 of this item's entries after seq 1 are not sealed by the log key and cannot be verified"; h.Records[0].Gap != want ||
		len(h.Records) != MaxHistoryLimit+1 || !h.Truncated {
		t.Fatalf("marker %q, %d records, truncated %v", h.Records[0].Gap, len(h.Records), h.Truncated)
	}
	hs, hm = appendAll(t, p, key1, Event{Kind: KindSeal})
	h, err = ItemHistory(p, vid, [][]byte{key1}, hs, hm, itemA, time.Time{}, MaxHistoryLimit)
	if err != nil {
		t.Fatal(err)
	}
	if want := "1100 of this item's entries up to seq 1102 were written without the log key (refusals, or while the vault " +
		"was locked): sealed against later edits, but who wrote them cannot be verified"; h.Records[0].Gap != want ||
		len(h.Records) != MaxHistoryLimit+1 || h.Records[1].Event.Seq != 102 || h.Records[MaxHistoryLimit].Event.Seq != 1101 {
		t.Fatalf("sealed marker %q, %d records", h.Records[0].Gap, len(h.Records))
	}
}
