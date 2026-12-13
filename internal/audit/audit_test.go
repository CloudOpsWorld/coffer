package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var vid = []byte("vault-id-0123456")

var (
	key1 = bytes.Repeat([]byte{1}, 32)
	key2 = bytes.Repeat([]byte{2}, 32)
	key3 = bytes.Repeat([]byte{3}, 32)
)

func ev(kind string) Event {
	return Event{Kind: kind, Item: "github", ItemID: "id1", Requester: "ssh", PID: 42, Decision: "allow", Method: "touch"}
}

// lockedEv is ev as the agent writes it unkeyed: no item id (the agent's
// only unkeyed item entries are refusals, see denied).

// lockedEv is ev as the agent writes it unkeyed: no item id (the agent's
// only unkeyed item entries are refusals, see denied).
func lockedEv(kind string) Event {
	e := ev(kind)
	e.ItemID = ""
	return e
}

func newLog(t *testing.T) (*Log, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, p
}

func lines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func writeLines(t *testing.T, p string, ls []string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fill(t *testing.T, l *Log, n int) (uint64, []byte) {
	t.Helper()
	var seq uint64
	var mac []byte
	var err error
	for i := 0; i < n; i++ {
		if seq, mac, err = l.Append(key1, ev("reveal")); err != nil {
			t.Fatal(err)
		}
	}
	return seq, mac
}

func wantTampered(t *testing.T, err error, seq uint64) {
	t.Helper()
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v, want ErrTampered", err)
	}
	var te *TamperError
	if !errors.As(err, &te) || te.Seq != seq {
		t.Fatalf("err = %v, want tamper at seq %d", err, seq)
	}
}

func TestAppendVerify(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	if seq != 5 || len(mac) != 32 {
		t.Fatalf("seq=%d mac=%d", seq, len(mac))
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	// reopen continues the chain
	l.Close()
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	seq, mac, err = l2.Append(key1, ev("lock"))
	if err != nil || seq != 6 {
		t.Fatalf("seq=%d err=%v", seq, err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key2}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestEditMiddleDetected(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	ls := lines(t, p)
	ls[2] = strings.Replace(ls[2], `"allow"`, `"deny"`, 1)
	writeLines(t, p, ls)
	wantTampered(t, Verify(p, vid, [][]byte{key1}, seq, mac), 3)
}

func TestTruncateTailDetected(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	ls := lines(t, p)
	writeLines(t, p, ls[:4])
	err := Verify(p, vid, [][]byte{key1}, seq, mac)
	if !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
	writeLines(t, p, nil)
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("empty: %v", err)
	}
	l.Close()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("missing: %v", err)
	}
}

func TestRebuiltChainWithoutKeyDetected(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 5)
	// attacker rebuilds the whole log with a key they guessed
	p2 := filepath.Join(t.TempDir(), "forged.log")
	f, err := Open(p2, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for i := 0; i < 5; i++ {
		if _, _, err = f.Append(key2, ev("reveal")); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(p2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
	// rebuilt with unkeyed SHA chain only
	p3 := filepath.Join(t.TempDir(), "unkeyed.log")
	u, err := Open(p3, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	for i := 0; i < 5; i++ {
		if err := u.AppendLocked(ev("reveal")); err != nil {
			t.Fatal(err)
		}
	}
	b, err = os.ReadFile(p3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("unkeyed rebuild: %v", err)
	}
}

func TestLockedEventsSealed(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 1)
	if err := l.AppendLocked(lockedEv("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	if err := l.AppendLocked(lockedEv("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	// before sealing, the anchored prefix still verifies
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	seq, mac, err := l.Seal([][]byte{key1}, seq, mac)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 4 {
		t.Fatalf("seal seq = %d, want 4", seq)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	ls := lines(t, p)
	if len(ls) != 4 || strings.Count(strings.Join(ls, "\n"), `"unlock-failed"`) != 2 {
		t.Fatalf("log = %v", ls)
	}
	// editing a sealed unkeyed event is caught
	ls[1] = strings.Replace(ls[1], `"allow"`, `"deny"`, 1)
	writeLines(t, p, ls)
	wantTampered(t, Verify(p, vid, [][]byte{key1}, seq, mac), 2)
	// Seal with nothing pending is a no-op returning the head
	l2, _ := newLog(t)
	s1, m1 := fill(t, l2, 2)
	s2, m2, err := l2.Seal([][]byte{key1}, s1, m1)
	if err != nil || s1 != s2 || !bytes.Equal(m1, m2) {
		t.Fatalf("idle seal: %d %d %v", s1, s2, err)
	}
}

func TestNoSecretFieldInEvent(t *testing.T) {
	rt := reflect.TypeOf(Event{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		if f.Type.Kind() == reflect.Slice || f.Type.Kind() == reflect.Array {
			t.Fatalf("Event.%s is a %s", f.Name, f.Type)
		}
	}
}

func rotatedLog(t *testing.T) (string, uint64, []byte) {
	l, p := newLog(t)
	fill(t, l, 2)
	if _, _, err := l.RotateKey(key1, key2); err != nil {
		t.Fatal(err)
	}
	var seq uint64
	var mac []byte
	var err error
	for i := 0; i < 2; i++ {
		if seq, mac, err = l.Append(key2, ev("rekey")); err != nil {
			t.Fatal(err)
		}
	}
	return p, seq, mac
}

func TestVerifyAcrossRotation(t *testing.T) {
	p, seq, mac := rotatedLog(t)
	if seq != 5 {
		t.Fatalf("seq = %d", seq)
	}
	if err := Verify(p, vid, [][]byte{key1, key2}, seq, mac); err != nil {
		t.Fatal(err)
	}
	// second rotation
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, _, err := l.RotateKey(key2, key3); err != nil {
		t.Fatal(err)
	}
	seq, mac, err = l.Append(key3, ev("lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1, key2, key3}, seq, mac); err != nil {
		t.Fatal(err)
	}
	// the entry commits to the new key, never contains it
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, key2) || strings.Contains(string(b), "0202020202") {
		t.Fatal("raw key in log")
	}
	// a rotation that commits to a different key than the one supplied fails
	if err := Verify(p, vid, [][]byte{key1, key3, key3}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("wrong commit: %v", err)
	}
}

func TestRotationEntryWithoutOldKeyFails(t *testing.T) {
	p, seq, mac := rotatedLog(t)
	// only the current key: the old-key MACs (and the rotation entry) cannot verify
	if err := Verify(p, vid, [][]byte{key2}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
	// old key only: rotation has no successor key
	err := Verify(p, vid, [][]byte{key1}, 0, nil)
	wantTampered(t, err, 3)
	// a rotation entry MAC'd under the new key (not the old) is rejected
	l, p2 := newLog(t)
	fill(t, l, 1)
	if _, _, err := l.RotateKey(key2, key2); err != nil { // wrong "old" key
		t.Fatal(err)
	}
	wantTampered(t, Verify(p2, vid, [][]byte{key1, key2}, 0, nil), 2)
}

func TestSealRefusesForgedHistory(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 3)
	l.Close()
	// attacker replaces the file with a fresh unkeyed chain
	p3 := filepath.Join(t.TempDir(), "forged.log")
	u, err := Open(p3, vid)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := u.AppendLocked(ev("reveal")); err != nil {
			t.Fatal(err)
		}
	}
	u.Close()
	b, err := os.ReadFile(p3)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if _, _, err := l2.Seal([][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("Seal over forged history: %v", err)
	}
	if got, err := os.ReadFile(p); err != nil || !bytes.Equal(got, b) {
		t.Fatal("Seal wrote to a forged log")
	}
}

func TestSealChecksInMemoryTail(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 2)
	fill(t, l, 2) // keyed events after the persisted head
	ls := lines(t, p)
	writeLines(t, p, ls[:3]) // attacker drops the last one; head prefix still fine
	if _, _, err := l.Seal([][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
}

func TestTornLastLineRecovered(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 3)
	l.Close()
	frag := []byte(`{"seq":4,"time":"2026-01-01T00:0`)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(frag); err != nil {
		t.Fatal(err)
	}
	f.Close()
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	ls := lines(t, p)
	if len(ls) != 4 || !strings.Contains(ls[3], `"log-recovered"`) || !strings.Contains(ls[3], "dropped-bytes=32") {
		t.Fatalf("log = %v", ls)
	}
	sum := sha256.Sum256(frag)
	if !strings.Contains(ls[3], hex.EncodeToString(sum[:])) || strings.Contains(ls[3], `"keyed":true`) {
		t.Fatal("recovery event wrong")
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l2.Append(key1, ev("lock")); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedOpenAndQuarantine(t *testing.T) {
	l, p := newLog(t)
	fill(t, l, 3)
	l.Close()
	ls := lines(t, p)
	ls[1] = "garbage"
	writeLines(t, p, ls)
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p, vid); !errors.Is(err, ErrTampered) {
		t.Fatalf("err = %v", err)
	}
	if after, err := os.ReadFile(p); err != nil || !bytes.Equal(before, after) {
		t.Fatal("Open modified a tampered file")
	}
	np, err := Quarantine(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(filepath.Base(np), "audit.log.tampered-") {
		t.Fatalf("name %s", np)
	}
	if got, err := os.ReadFile(np); err != nil || !bytes.Equal(got, before) {
		t.Fatal("quarantined file altered")
	}
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	nl := lines(t, p)
	sum := sha256.Sum256(before)
	if len(nl) != 1 || !strings.Contains(nl[0], `"log-quarantined"`) || !strings.Contains(nl[0], hex.EncodeToString(sum[:])) ||
		!strings.Contains(nl[0], filepath.Base(np)) {
		t.Fatalf("fresh log = %v", nl)
	}
}

func TestNonCanonicalLineRejected(t *testing.T) {
	l, p := newLog(t)
	seq, mac := fill(t, l, 2)
	ls := lines(t, p)
	ls[0] = strings.Replace(ls[0], `{"seq"`, `{ "seq"`, 1)
	writeLines(t, p, ls)
	wantTampered(t, Verify(p, vid, [][]byte{key1}, seq, mac), 1)
	ls = lines(t, p)
	ls[0] = strings.Replace(ls[0], `{ "seq"`, `{"seq"`, 1)
	if err := os.WriteFile(p, []byte(strings.Join(ls, "\r\n")+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("CRLF: %v", err)
	}
}

func TestLongLineReportsNextSeq(t *testing.T) {
	l, p := newLog(t)
	fill(t, l, 2)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(bytes.Repeat([]byte("x"), 2<<20), '\n')); err != nil {
		t.Fatal(err)
	}
	f.Close()
	wantTampered(t, Verify(p, vid, [][]byte{key1}, 0, nil), 3)
}

func TestRotationCrashConsistency(t *testing.T) {
	// log has the rotation entry but the vault lacks the new key: clear error
	l, p := newLog(t)
	fill(t, l, 2)
	rs, rm, err := l.RotateKey(key1, key2)
	if err != nil {
		t.Fatal(err)
	}
	err = Verify(p, vid, [][]byte{key1}, 0, nil)
	wantTampered(t, err, 3)
	if !strings.Contains(err.Error(), "successor") {
		t.Fatalf("unclear error: %v", err)
	}
	if err := Verify(p, vid, [][]byte{key1, key2}, rs, rm); err != nil {
		t.Fatal(err)
	}
	// commitment is bound to the vault
	if err := Verify(p, []byte("another-vault-id"), [][]byte{key1, key2}, rs, rm); !errors.Is(err, ErrTampered) {
		t.Fatalf("other vault: %v", err)
	}
	// more than one unused key is not tolerated
	l2, p2 := newLog(t)
	seq, mac := fill(t, l2, 2)
	if err := Verify(p2, vid, [][]byte{key1, key2, key3}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("two unused keys: %v", err)
	}
}

func TestSealCompletesPendingRotation(t *testing.T) {
	// vault saved with k2 (step a), log lacks the rotation entry
	l, p := newLog(t)
	seq, mac := fill(t, l, 2)
	keys := [][]byte{key1, key2}
	if err := Verify(p, vid, keys, seq, mac); err != nil {
		t.Fatalf("trailing unused key: %v", err)
	}
	if err := l.AppendLocked(lockedEv("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	s, m, err := l.Seal(keys, seq, mac)
	if err != nil {
		t.Fatal(err)
	}
	ls := lines(t, p)
	if len(ls) != 5 || !strings.Contains(ls[3], `"log-key-rotated"`) || !strings.Contains(ls[4], `"seal"`) || s != 5 {
		t.Fatalf("log = %v", ls)
	}
	if err := Verify(p, vid, keys, s, m); err != nil {
		t.Fatal(err)
	}
	// nothing at or after the rotation verifies under the retired key
	if err := Verify(p, vid, [][]byte{key1}, 0, nil); !errors.Is(err, ErrTampered) {
		t.Fatalf("old key only: %v", err)
	}
	// later appends under k2 continue the chain
	s, m, err = l.Append(key2, ev("lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, keys, s, m); err != nil {
		t.Fatal(err)
	}
}

func TestQuarantineRebaseSealVerify(t *testing.T) {
	l, p := newLog(t)
	oldSeq, oldMAC := fill(t, l, 3)
	l.Close()
	ls := lines(t, p)
	ls[1] = "garbage"
	writeLines(t, p, ls)
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	np, err := Quarantine(p)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	keys := [][]byte{key1, key2} // vault was rekeyed: rebase must MAC under k2
	// before rebase the stale head makes Seal refuse
	if _, _, err := l2.Seal(keys, oldSeq, oldMAC); !errors.Is(err, ErrTampered) {
		t.Fatalf("seal on stale head: %v", err)
	}
	sum := sha256.Sum256(old)
	seq, mac, err := l2.Rebase(keys, oldSeq, oldMAC)
	if err != nil || seq != 2 {
		t.Fatalf("rebase: %d %v", seq, err)
	}
	if _, _, err := l2.Rebase(keys, oldSeq, oldMAC); err == nil {
		t.Fatal("second rebase accepted")
	}
	if err := l2.AppendLocked(lockedEv("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	s, m, err := l2.Seal(keys, seq, mac)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyReport(p, vid, keys, s, m)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Rebased || rep.Entries != 4 || rep.QuarantinedName != filepath.Base(np) || rep.QuarantinedSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("report = %+v", rep)
	}
	if !strings.Contains(strings.Join(lines(t, p), "\n"), hex.EncodeToString(oldMAC)) {
		t.Fatal("rebase does not commit to old head")
	}
}

func TestForgedQuarantineStartRejected(t *testing.T) {
	// real history with a keyed head
	l, _ := newLog(t)
	seq, mac := fill(t, l, 3)
	// attacker's replacement: unkeyed quarantine start, unkeyed rebase
	p := filepath.Join(t.TempDir(), "forged.log")
	f, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := f.write(nil, Event{Kind: KindLogQuarantined, Item: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.write(nil, Event{Kind: KindLogRebased}); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("forged vs real head: %v", err)
	}
	wantTampered(t, Verify(p, vid, [][]byte{key1}, 0, nil), 2) // unkeyed rebase is structurally invalid
	if _, _, err := f.Rebase([][]byte{key1}, 0, nil); err == nil {
		t.Fatal("rebase on a log that already has entry 2")
	}
	// keyed rebase written by someone without the key
	p2 := filepath.Join(t.TempDir(), "forged2.log")
	g, err := Open(p2, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, _, err := g.write(nil, Event{Kind: KindLogQuarantined}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.Rebase([][]byte{key2}, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p2, vid, [][]byte{key1}, 2, mac); !errors.Is(err, ErrTampered) {
		t.Fatalf("wrong-key rebase: %v", err)
	}
}

func TestInvalidUTF8Requester(t *testing.T) {
	l, p := newLog(t)
	e := ev("ssh-sign")
	e.Requester = "/tmp/ev\xffil"
	seq, mac, err := l.Append(key1, e)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	l.Close()
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	seq, mac, err = l2.Append(key1, ev("lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lines(t, p)[0], "/tmp/ev\ufffdil") && !strings.Contains(lines(t, p)[0], "/tmp/ev\uFFFDil") {
		t.Fatalf("not sanitised: %s", lines(t, p)[0])
	}
}

// quarantinedLog returns an opened fresh log holding only log-quarantined.
func quarantinedLog(t *testing.T) (*Log, string) {
	t.Helper()
	l, p := newLog(t)
	fill(t, l, 2)
	l.Close()
	ls := lines(t, p)
	ls[0] = "garbage"
	writeLines(t, p, ls)
	if _, err := Quarantine(p); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l2.Close() })
	return l2, p
}

func TestRebasedLogSurvivesLaterRekey(t *testing.T) {
	l, p := quarantinedLog(t)
	seq, mac, err := l.Rebase([][]byte{key1, key2}, 9, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.AppendLocked(lockedEv("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	if seq, mac, err = l.Seal([][]byte{key1, key2}, seq, mac); err != nil {
		t.Fatal(err)
	}
	// rekey: (a) vault saved with [k1,k2,k3]; the rebased log still verifies
	// (pending rotation tolerated)
	keys := [][]byte{key1, key2, key3}
	if err := Verify(p, vid, keys, seq, mac); err != nil {
		t.Fatalf("after vault rekey, before rotation entry: %v", err)
	}
	// (b) RotateKey k2->k3, (c) head = rotation entry, then appends under k3
	if seq, mac, err = l.RotateKey(key2, key3); err != nil {
		t.Fatal(err)
	}
	if seq, mac, err = l.Append(key3, ev("unlock")); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyReport(p, vid, keys, seq, mac)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Rebased || rep.Entries != 6 {
		t.Fatalf("report = %+v", rep)
	}
	if err := l.AppendLocked(lockedEv("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	s, m, err := l.Seal(keys, seq, mac)
	if err != nil || s != 8 {
		t.Fatalf("seal after rekey: %d %v", s, err)
	}
	if err := Verify(p, vid, keys, s, m); err != nil {
		t.Fatal(err)
	}
	// the k2-MAC'd rebase entry does not verify under the k3 id
	if err := Verify(p, vid, [][]byte{key3}, 0, nil); !errors.Is(err, ErrTampered) {
		t.Fatalf("k3 only: %v", err)
	}
}

func TestRebasedLogSealCompletesPendingRotation(t *testing.T) {
	l, p := quarantinedLog(t)
	seq, mac, err := l.Rebase([][]byte{key1, key2}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{key1, key2, key3} // vault rekeyed, rotation entry not written
	if err := l.AppendLocked(lockedEv("unlock-failed")); err != nil {
		t.Fatal(err)
	}
	s, m, err := l.Seal(keys, seq, mac)
	if err != nil {
		t.Fatal(err)
	}
	ls := lines(t, p)
	if len(ls) != 5 || !strings.Contains(ls[3], `"log-key-rotated"`) || !strings.Contains(ls[4], `"seal"`) {
		t.Fatalf("log = %v", ls)
	}
	if err := Verify(p, vid, keys, s, m); err != nil {
		t.Fatal(err)
	}
}

func TestRebaseKeyIDMatchesNoKey(t *testing.T) {
	l, p := quarantinedLog(t)
	seq, mac, err := l.Rebase([][]byte{key3}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key3}, seq, mac); err != nil {
		t.Fatal(err)
	}
	err = Verify(p, vid, [][]byte{key1, key2}, seq, mac)
	wantTampered(t, err, 2)
	if !strings.Contains(err.Error(), "key id") {
		t.Fatalf("unclear error: %v", err)
	}
	// key id is bound to the vault
	wantTampered(t, Verify(p, []byte("another-vault-id"), [][]byte{key3}, 0, nil), 2)
	// the same key listed twice is ambiguous
	wantTampered(t, Verify(p, vid, [][]byte{key3, key3}, 0, nil), 2)
}

func TestKeyedBy(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if ok, err := KeyedBy(p, [][]byte{k1}); ok || err != nil {
		t.Fatalf("missing log: %v %v", ok, err)
	}
	l, err := Open(p, []byte("vault-1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.AppendLocked(Event{Kind: KindDenied}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Append(k1, Event{Kind: KindUnlock}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Append(k1, Event{Kind: KindPut, Item: "x"}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if ok, _ := KeyedBy(p, [][]byte{k2}); ok {
		t.Fatal("another key's log reported as keyed by it")
	}
	if ok, _ := KeyedBy(p, [][]byte{k2, k1}); !ok {
		t.Fatal("own log not recognised")
	}
	// Tampering with one entry still leaves the log recognisably ours.
	b, _ := os.ReadFile(p)
	os.WriteFile(p, bytes.Replace(b, []byte(`"kind":"put"`), []byte(`"kind":"pux"`), 1), 0o600)
	if ok, _ := KeyedBy(p, [][]byte{k1}); !ok {
		t.Fatal("tampered own log not recognised")
	}
}
