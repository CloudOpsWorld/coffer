package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// FR-2: every reader of the log path opens it through the regular-file
// opener, so a FIFO, device or directory put there is refused instead of
// blocking (or being read) with the agent's lock held. A directory stands
// in for a FIFO here (fifo_unix_test.go has the FIFO itself).
func TestLogReadersRefuseNonRegular(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	checkNonRegularRefused(t, p)
}

// checkNonRegularRefused runs every reader of the log path on p, each
// bounded in time, and wants errNotRegular from all.
func checkNonRegularRefused(t *testing.T, p string) {
	t.Helper()
	calls := map[string]func() error{
		"Open": func() error {
			l, err := Open(p, vid)
			if err == nil {
				l.Close()
			}
			return err
		},
		"Verify": func() error { return Verify(p, vid, [][]byte{key1}, 0, nil) },
		"ItemHistory": func() error {
			_, err := ItemHistory(p, vid, [][]byte{key1}, 0, nil, itemA, time.Time{}, 0)
			return err
		},
		"Quarantine": func() error { _, err := Quarantine(p); return err },
		"KeyedBy":    func() error { _, err := KeyedBy(p, [][]byte{key1}); return err },
		"OpenRegular": func() error {
			f, err := OpenRegular(p)
			if err == nil {
				f.Close()
			}
			return err
		},
	}
	for name, call := range calls {
		done := make(chan error, 1)
		go func() { done <- call() }()
		select {
		case err := <-done:
			if !errors.Is(err, errNotRegular) {
				t.Errorf("%s: %v, want not a regular file", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s blocked on a non-regular log path", name)
		}
	}
}

// rawAppend appends e to the log at p as an unkeyed entry, bypassing the
// writer's field cap (as a same-user process can).
func rawAppend(t *testing.T, p string, e Event) {
	t.Helper()
	ls := lines(t, p)
	var last Event
	if err := json.Unmarshal([]byte(ls[len(ls)-1]), &last); err != nil {
		t.Fatal(err)
	}
	e.Seq, e.Prev, e.V, e.Keyed = last.Seq+1, last.MAC, EntryVersion, false
	e.Time = time.Now().UTC().Round(0)
	m, err := macOf(nil, e)
	if err != nil {
		t.Fatal(err)
	}
	e.MAC = hex.EncodeToString(m)
	b, err := json.Marshal(&e)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
}

// FR-2: readers accept 1 MiB lines but the writer caps every string
// field at maxField; history clips what it keeps to the same cap, so
// oversized forged lines cannot make it hold about 1 MiB per event.
func TestHistoryOversizedFieldsClipped(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	hs, hm := appendAll(t, p, key1, created)
	big := strings.Repeat("x", 700<<10)
	for i := 0; i < 3; i++ {
		e := denied(itemA, ActionReveal)
		e.Method, e.Requester, e.Item, e.Key = big, big[:100<<10], big[:50<<10], big[:10<<10]
		rawAppend(t, p, e)
	}
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	n := 0
	for _, r := range h.Records {
		if r.Event == nil {
			continue
		}
		n++
		for _, s := range []string{r.Event.Kind, r.Event.Item, r.Event.ItemID, r.Event.Requester, r.Event.Decision,
			r.Event.Method, r.Event.Key, r.Event.Field, r.Event.Action} {
			if len(s) > maxField+len(truncMark) {
				t.Fatalf("kept a %d-byte field", len(s))
			}
		}
		if !strings.HasSuffix(r.Event.Method, truncMark) {
			t.Fatalf("clipped field not marked: ...%q", r.Event.Method[len(r.Event.Method)-20:])
		}
	}
	if n != 3 {
		t.Fatalf("%d events: %v", n, shape(h))
	}
}

func setSideBudget(t *testing.T, n int64) {
	t.Helper()
	saved := maxSideLogsTotal
	maxSideLogsTotal = n
	t.Cleanup(func() { maxSideLogsTotal = saved })
}

// FR-2 (ledger N-1): the bytes one history call reads from side logs are
// bounded in total, not only per file (hard links, many copies); side
// logs left unread are named by a marker.
func TestHistorySideLogReadBudget(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	sp, hs, hm := anchoredBeforeRestore(t, p)
	fi, err := os.Stat(sp)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(sp)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(fmt.Sprintf("%s.tampered-%d", p, i), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Enough for the anchored file (two passes) and two unanchored ones.
	setSideBudget(t, 4*fi.Size())
	h := history(t, p, [][]byte{key1}, hs, hm, itemA)
	name := filepath.Base(sp)
	wantShape(t, h,
		"audit.log|3 side logs were not read: this request's side-log read budget of "+
			fmt.Sprint(4*fi.Size())+" bytes is spent (the first: audit.log.tampered-2)",
		"audit.log|2 side logs are not anchored by the current log; their tails cannot be verified and their "+
			"entries are not shown (the first: audit.log.tampered-0)",
		name+"|reveal/reveal/web",
		"audit.log|"+restoreGap)
}
