package audit

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func setVersion(t *testing.T, v int) {
	t.Helper()
	old := entryVersion
	entryVersion = v
	t.Cleanup(func() { entryVersion = old })
}

// forge rewrites line i of the log with edit applied and its MAC recomputed
// under key1, so only the version checks can reject it.
func forge(t *testing.T, p string, i int, edit func(*Event)) {
	t.Helper()
	ls := lines(t, p)
	var e Event
	if err := json.Unmarshal([]byte(ls[i]), &e); err != nil {
		t.Fatal(err)
	}
	edit(&e)
	var key []byte
	if e.Keyed {
		key = key1
	}
	mac, err := macOf(key, e)
	if err != nil {
		t.Fatal(err)
	}
	e.MAC = hex.EncodeToString(mac)
	b, _ := json.Marshal(&e)
	ls[i] = string(b)
	writeLines(t, p, ls)
}

func TestV2EntriesWritten(t *testing.T) {
	l, p := newLog(t)
	e := ev(KindReveal)
	e.Field, e.Action = "password", ActionTOTP
	seq, mac, err := l.Append(key1, e)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.AppendLocked(lockedEv(KindLock)); err != nil {
		t.Fatal(err)
	}
	for _, ln := range lines(t, p) {
		if !strings.Contains(ln, `"v":2`) {
			t.Fatalf("entry without v:2: %s", ln)
		}
	}
	if !strings.Contains(lines(t, p)[0], `"field":"password","action":"totp"`) {
		t.Fatalf("field/action missing: %s", lines(t, p)[0])
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
}

func TestV1LogStillVerifies(t *testing.T) {
	setVersion(t, 0)
	l, p := newLog(t)
	seq, mac := fill(t, l, 3)
	if strings.Contains(lines(t, p)[0], `"v"`) {
		t.Fatal("v1 entry carries v")
	}
	entryVersion = EntryVersion
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
}

func TestMixedV1ThenV2Verifies(t *testing.T) {
	setVersion(t, 0)
	l, p := newLog(t)
	fill(t, l, 2)
	entryVersion = EntryVersion
	seq, mac := fill(t, l, 2)
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	l.Close()
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	l2.Close()
}

func TestV1AfterV2Tampered(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 3)
	forge(t, p, 2, func(e *Event) { e.V = 0 })
	wantTampered(t, Verify(p, vid, [][]byte{key1}, seq, mac), 3)
}

func TestUnknownVersionTampered(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 3)
	forge(t, p, 1, func(e *Event) { e.V = 3 })
	err := Verify(p, vid, [][]byte{key1}, seq, mac)
	wantTampered(t, err, 2)
	if !strings.Contains(err.Error(), "unsupported entry version") {
		t.Fatalf("err = %v", err)
	}
}

func TestV1EntryWithFieldTampered(t *testing.T) {
	setVersion(t, 0)
	l, p := newLog(t)
	seq, mac := fill(t, l, 2)
	for _, edit := range []func(*Event){
		func(e *Event) { e.Field = "password" },
		func(e *Event) { e.Action = ActionReveal },
	} {
		forge(t, p, 1, edit)
		err := Verify(p, vid, [][]byte{key1}, seq, mac)
		wantTampered(t, err, 2)
		if !strings.Contains(err.Error(), "v1 entry with v2 fields") {
			t.Fatalf("err = %v", err)
		}
		forge(t, p, 1, func(e *Event) { e.Field, e.Action = "", "" })
	}
	_ = errors.Is
}

func TestFieldActionCapped(t *testing.T) {
	l, p := newLog(t)
	e := ev(KindReveal)
	e.Field = strings.Repeat("f", maxField*2)
	e.Action = strings.Repeat("a", maxField*2) + "\xff"
	seq, mac, err := l.Append(key1, e)
	if err != nil {
		t.Fatal(err)
	}
	var got Event
	if err := json.Unmarshal([]byte(lines(t, p)[0]), &got); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{got.Field, got.Action} {
		if len(s) > maxField+len(truncMark) || !strings.HasSuffix(s, truncMark) {
			t.Fatalf("not capped: len %d", len(s))
		}
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
}
