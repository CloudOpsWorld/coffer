package audit

import (
	"bytes"
	"path/filepath"
	"testing"
)

// A log a quarantine started and that was never anchored (the unlock was
// locked after the move) is recognised, and RequarantineStop starts a log
// whose rebase anchors the EARLIER side file.
func TestUnanchoredFreshAndRequarantine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	vid := []byte("vault")
	k := bytes.Repeat([]byte{7}, 32)
	keys := KeyList{k}
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	hs, hm, err := l.Append(k, Event{Kind: KindUnlock})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	s1, err := Quarantine(p)
	if err != nil {
		t.Fatal(err)
	}
	// Locked-time entries after the move (unkeyed).
	tl, err := OpenTail(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	err = tl.AppendLocked(Event{Kind: KindUnlockFailed, Decision: "locked"})
	tl.Close()
	if err != nil {
		t.Fatal(err)
	}

	l, err = Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	name, sha, ok, err := l.UnanchoredFresh(keys, hs, hm)
	if err != nil || !ok || name != filepath.Base(s1) || sha == "" {
		t.Fatalf("UnanchoredFresh = %q %q %v %v", name, sha, ok, err)
	}
	// A keyed entry other than the rebase: not a lone fresh log.
	if _, _, err := l.Append(k, Event{Kind: KindLock}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := l.UnanchoredFresh(keys, hs, hm); ok || err != nil {
		t.Fatalf("with a keyed entry: ok=%v, %v", ok, err)
	}
	l.Close()

	// Requarantine: the new log names s1; rebased on the vault head, it
	// verifies as rebased from s1.
	s2, err := RequarantineStop(p, nil, name, sha)
	if err != nil || s2 == "" || s2 == s1 {
		t.Fatalf("RequarantineStop = %q, %v", s2, err)
	}
	l, err = OpenFresh(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	seq, mac, err := l.RebaseWith(keys, hs, hm)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyReport(p, vid, [][]byte{k}, seq, mac)
	if err != nil || !rep.Rebased || rep.QuarantinedName != filepath.Base(s1) {
		t.Fatalf("VerifyReport = %+v, %v; want rebased from %s", rep, err, filepath.Base(s1))
	}
	// A fresh log rebased on the vault head but not yet anchored (the Save
	// did not happen) still counts; on another head it does not.
	if _, _, ok, err := l.UnanchoredFresh(keys, hs, hm); !ok || err != nil {
		t.Fatalf("rebased, unanchored: ok=%v, %v", ok, err)
	}
	if _, _, ok, _ := l.UnanchoredFresh(keys, hs+1, hm); ok {
		t.Fatal("rebase entry naming another head accepted")
	}
}
