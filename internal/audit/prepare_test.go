package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Prepare seals entries in memory only: nothing reaches the file until
// Commit, the key is not needed by Commit (it may be wiped in between),
// and the committed entries verify like appended ones.
func TestPrepareCommit(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	vid := []byte("vault")
	key := bytes.Repeat([]byte{7}, 32)
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, _, err := l.Append(key, Event{Kind: KindUnlock}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p)
	k := bytes.Clone(key)
	pe, err := l.Prepare(k, Event{Kind: KindDenied, Decision: decisionTest}, Event{Kind: KindLock, Method: "user"})
	if err != nil {
		t.Fatal(err)
	}
	clear(k) // the key is gone before the write
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("Prepare wrote to the file")
	}
	seq, mac, err := l.Commit(pe)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 3 || len(mac) != sha256.Size {
		t.Fatalf("Commit = %d, %x", seq, mac)
	}
	if err := Verify(p, vid, [][]byte{key}, seq, mac); err != nil {
		t.Fatalf("Verify after Commit: %v", err)
	}
	// A prepared run whose tail moved on is refused, writing nothing.
	stale, err := l.Prepare(key, Event{Kind: KindLock})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Append(key, Event{Kind: KindUnlock}); err != nil {
		t.Fatal(err)
	}
	before, _ = os.ReadFile(p)
	if _, _, err := l.Commit(stale); err == nil {
		t.Fatal("Commit of a stale prepared entry succeeded")
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("a refused Commit wrote to the file")
	}
	// Unkeyed runs work too; a tail-only log refuses keyed ones.
	if pu, err := l.Prepare(nil, Event{Kind: KindDenied, Decision: decisionTest}); err != nil {
		t.Fatal(err)
	} else if _, _, err := l.Commit(pu); err != nil {
		t.Fatal(err)
	}
	tl, err := OpenTail(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	if _, err := tl.Prepare(key, Event{Kind: KindLock}); err == nil {
		t.Fatal("a tail-only log prepared a keyed entry")
	}
}

const decisionTest = "test"

// wipeKeys is a Keys holder whose keys can be wiped while a read runs:
// MAC fails once they are.
type wipeKeys struct {
	mu   sync.Mutex
	keys [][]byte
	dead bool
	macs int
	// onMAC (optional) runs after each MAC, without mu.
	onMAC func(n int)
}

var errKeysGone = errors.New("keys wiped")

func (w *wipeKeys) Len() int { return len(w.keys) }

func (w *wipeKeys) MAC(i int, msg []byte) ([]byte, error) {
	w.mu.Lock()
	if w.dead {
		w.mu.Unlock()
		return nil, errKeysGone
	}
	m := hmac.New(sha256.New, w.keys[i])
	m.Write(msg)
	sum := m.Sum(nil)
	w.macs++
	n := w.macs
	w.mu.Unlock()
	if w.onMAC != nil {
		w.onMAC(n)
	}
	return sum, nil
}

func (w *wipeKeys) wipe() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, k := range w.keys {
		clear(k)
	}
	w.dead = true
}

// Reads through Keys never touch a raw key: once the holder wipes its keys
// mid-read, the read ends with the holder's error, passed through as is
// (never ErrTampered, so nothing is quarantined), for verify, history and
// Seal alike.
func TestKeysWipedMidRead(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	vid := []byte("vault")
	key := bytes.Repeat([]byte{9}, 32)
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	var seq uint64
	var mac []byte
	for i := range 20 {
		if seq, mac, err = l.Append(key, Event{Kind: KindReveal, Item: "x", ItemID: strings.Repeat("a", 32), Decision: "allow", Method: string(rune('a' + i))}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.AppendLocked(Event{Kind: KindDenied, Decision: "locked"}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	mk := func() *wipeKeys {
		w := &wipeKeys{keys: [][]byte{bytes.Clone(key)}}
		w.onMAC = func(n int) {
			if n == 5 {
				w.wipe()
			}
		}
		return w
	}
	snap, err := OpenSnapshot(p)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	if _, err := snap.VerifyReportWith(vid, mk(), seq, mac, nil); !errors.Is(err, errKeysGone) || errors.Is(err, ErrTampered) {
		t.Fatalf("verify with keys wiped mid-read = %v, want the holder's error", err)
	}
	if _, err := snap.ItemHistoryWith(vid, mk(), seq, mac, strings.Repeat("a", 32), time.Time{}, 100, nil); !errors.Is(err, errKeysGone) || errors.Is(err, ErrTampered) {
		t.Fatalf("history with keys wiped mid-read = %v, want the holder's error", err)
	}
	ol, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer ol.Close()
	before, _ := os.ReadFile(p)
	if _, _, err := ol.SealWith(mk(), seq, mac); !errors.Is(err, errKeysGone) || errors.Is(err, ErrTampered) {
		t.Fatalf("Seal with keys wiped mid-read = %v, want the holder's error", err)
	}
	if after, _ := os.ReadFile(p); !bytes.Equal(before, after) {
		t.Fatal("a Seal whose keys were wiped wrote to the log")
	}
	// Unwiped, the same holder verifies and seals as the raw keys do.
	w := &wipeKeys{keys: [][]byte{bytes.Clone(key)}}
	if _, err := snap.VerifyReportWith(vid, w, seq, mac, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ol.SealWith(w, seq, mac); err != nil {
		t.Fatal(err)
	}
}

// Then chains a keyed run after an unkeyed one (one Commit), and
// PrepareRotateKey seals the rotation entry before any I/O; both verify.
func TestPendingThenAndRotate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	vid := []byte("vault")
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, _, err := l.Append(k1, Event{Kind: KindUnlock}); err != nil {
		t.Fatal(err)
	}
	u, err := l.Prepare(nil, Event{Kind: KindDenied, Decision: decisionTest})
	if err != nil {
		t.Fatal(err)
	}
	run, err := u.Then(bytes.Clone(k1), Event{Kind: KindLock, Method: "user"})
	if err != nil {
		t.Fatal(err)
	}
	seq, mac, err := l.Commit(run)
	if err != nil || seq != 3 {
		t.Fatalf("Commit = %d, %v", seq, err)
	}
	if err := Verify(p, vid, [][]byte{k1}, seq, mac); err != nil {
		t.Fatal(err)
	}
	rot, err := l.PrepareRotateKey(bytes.Clone(k1), bytes.Clone(k2))
	if err != nil {
		t.Fatal(err)
	}
	if seq, mac, err = l.Commit(rot); err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{k1, k2}, seq, mac); err != nil {
		t.Fatal(err)
	}
}
