package audit

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// forgedReveal is what a same-user process can append to the log without
// the log key: a chain-valid unkeyed "reveal allow" entry for an item.
func forgedReveal(id string) Event {
	return Event{Kind: KindReveal, Item: "web", ItemID: id, Requester: "/home/bob/evil", Decision: "allow",
		Field: "password", Action: ActionReveal}
}

// denied is a refusal of an item, the one item entry the agent writes
// unkeyed (pre-prompt refusals, refusals while locked).
func denied(id, action string) Event {
	return Event{Kind: KindDenied, Item: "web", ItemID: id, Decision: "locked", Field: "password", Action: action}
}

// FR-1 (final review, Critical): a forged unkeyed item entry appended
// while the agent is stopped must never become a verified history event
// once the next unlock seals over it. The agent writes no unkeyed item
// entry other than a refusal, so verification rejects it (and Seal, which
// verifies first, refuses to seal over it).
func TestForgedUnkeyedItemEntryRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	appendAll(t, p, nil, forgedReveal(itemA)) // agent stopped: any process can do this
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, _, err := l.Seal([][]byte{key1}, hs, hm); !errors.Is(err, ErrTampered) {
		t.Fatalf("Seal over a forged unkeyed item entry: %v", err)
	}
	wantTampered(t, Verify(p, vid, [][]byte{key1}, hs, hm), 3)
	if _, err := ItemHistory(p, vid, [][]byte{key1}, hs, hm, itemA, time.Time{}, 0); !errors.Is(err, ErrTampered) {
		t.Fatalf("ItemHistory: %v", err)
	}
}

// The same forged entry inside an anchored side log: that log does not
// verify, so none of its entries are shown.
func TestForgedUnkeyedItemEntryInSideLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	appendAll(t, p, nil, forgedReveal(itemA))
	appendAll(t, p, key1, Event{Kind: KindSeal})
	name, sha := movedAside(t, p, "before-restore", "20260101T000000.000000000Z")
	hs, hm := appendAll(t, p, key1, Event{Kind: KindRestore, Item: "b.coffer", Key: MovedAsideText(name, sha)})
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	for _, r := range h.Records {
		if r.Event != nil {
			t.Fatalf("an event of the forged side log is shown: %v", shape(h))
		}
	}
	if len(h.Records) == 0 || !strings.HasPrefix(h.Records[0].Gap, name+": does not verify (seq 3: ") {
		t.Fatalf("history: %v", shape(h))
	}
}

// Refusals are the agent's own unkeyed item entries: they verify, but they
// stay unverified in history even after a later keyed entry seals them
// (sealed against later edits, not written under the log key).
func TestHistoryUnkeyedRefusalUnverifiedAfterSeal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendAll(t, p, key1, created, use(itemA, "web", ActionReveal))
	appendAll(t, p, nil, denied(itemA, ActionCopy))
	hs, hm := appendAll(t, p, key1, Event{Kind: KindSeal}, use(itemA, "web", ActionExport))
	if err := Verify(p, vid, [][]byte{key1}, hs, hm); err != nil {
		t.Fatal(err)
	}
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	wantShape(t, h,
		"audit.log|reveal/reveal/web",
		"audit.log|reveal/export/web",
		"audit.log|1 of this item's entries up to seq 5 was written without the log key (a refusal, or while the vault was locked): sealed against later edits, but who wrote it cannot be verified",
		"audit.log|denied/copy/web")
	r := h.Records[3]
	if !r.Unverified || !r.Sealed {
		t.Fatalf("sealed refusal: %+v", r)
	}
	for _, r := range h.Records[:2] {
		if r.Unverified || r.Sealed {
			t.Fatalf("keyed event: %+v", r)
		}
	}
}

// A log holding the bookkeeping entries the log itself writes unkeyed
// with a SHA-256 in ItemID (log-quarantined here; log-recovered in
// TestTornLastLineRecovered) still verifies, and rebases and seals.
func TestBookkeepingUnkeyedEntriesVerify(t *testing.T) {
	l, p := quarantinedLog(t)
	if err := Verify(p, vid, [][]byte{key1}, 0, nil); err != nil {
		t.Fatalf("quarantined: %v", err)
	}
	hs, hm, err := l.Rebase([][]byte{key1}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Seal([][]byte{key1}, hs, hm); err != nil {
		t.Fatalf("seal: %v", err)
	}
}
