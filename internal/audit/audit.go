// Package audit implements coffer's tamper-evident audit log.
//
// The log is a file of JSON lines. Every entry carries the MAC of its
// predecessor (Prev) and its own MAC, so the entries form a hash chain.
// While the vault is unlocked, entries are MAC'd with HMAC-SHA-256 under the
// vault's log key (Keyed=true). While it is locked there is no key, so
// entries are chained with plain SHA-256 (Keyed=false); Seal later appends a
// keyed entry whose MAC covers the unkeyed tail through Prev, authenticating
// it retroactively. The newest keyed (seq, MAC) pair is stored in the vault
// header (the "head"), so deleting or rewriting a suffix of the file, or
// rebuilding the chain without the key, is detected by Verify.
//
// When the vault's log key rotates (Rekey), RotateKey appends an entry of
// kind "log-key-rotated" MAC'd under the OLD key whose Item field commits to
// the new key as hex(HMAC-SHA-256(newKey, "coffer log-key commit v1")); the
// raw key is never written. Later entries chain under the new key.
//
// Events never carry secret values; Event has no byte-slice fields.
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Event kinds.
const (
	KindUnlock         = "unlock"
	KindUnlockFailed   = "unlock-failed"
	KindLock           = "lock"
	KindReveal         = "reveal"
	KindSSHSign        = "ssh-sign"
	KindDenied         = "denied"
	KindPut            = "put"
	KindDelete         = "delete"
	KindBackup         = "backup"
	KindRestore        = "restore"
	KindEnroll         = "enroll"
	KindRotateRecovery = "rotate-recovery"
	KindRekey          = "rekey"
	KindPasswd         = "passwd"
	KindSeal           = "seal"            // written by Seal
	KindLogKeyRotated  = "log-key-rotated" // written by RotateKey
)

const commitLabel = "coffer log-key commit v1"

// ErrTampered is matched (errors.Is) by every integrity failure.
var ErrTampered = errors.New("audit: log tampered")

// TamperError identifies the first entry that failed verification.
type TamperError struct {
	Seq    uint64
	Reason string
}

func (e *TamperError) Error() string {
	return fmt.Sprintf("audit: log tampered at seq %d: %s", e.Seq, e.Reason)
}
func (e *TamperError) Is(target error) bool { return target == ErrTampered }

func tampered(seq uint64, why string) error { return &TamperError{Seq: seq, Reason: why} }

// Event is one audit record. Seq, Time, Keyed, Prev and MAC are filled in by
// the log. For kind log-key-rotated, Item holds the new-key commitment.
type Event struct {
	Seq       uint64    `json:"seq"`
	Time      time.Time `json:"time"`
	Kind      string    `json:"kind"`
	Item      string    `json:"item,omitempty"`
	ItemID    string    `json:"item_id,omitempty"`
	Requester string    `json:"requester,omitempty"`
	PID       int       `json:"pid,omitempty"`
	Decision  string    `json:"decision,omitempty"`
	Method    string    `json:"method,omitempty"`
	Keyed     bool      `json:"keyed"`
	Prev      string    `json:"prev"`
	MAC       string    `json:"mac"`
}

// Log is an append-only audit log file. It is safe for concurrent use by
// goroutines of one process; the daemon is the only writer.
type Log struct {
	mu       sync.Mutex
	f        *os.File
	seq      uint64
	lastMAC  string
	lastKeys bool // newest entry is keyed
}

// Open opens (creating if needed) the log and positions at its tail. A
// malformed existing file yields an ErrTampered error.
func Open(path string) (*Log, error) {
	l := &Log{}
	if b, err := os.ReadFile(path); err == nil {
		if err := l.scan(bytes.NewReader(b)); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
}

func (l *Log) scan(r io.Reader) error {
	return scanEntries(r, func(e *Event) error {
		l.seq, l.lastMAC, l.lastKeys = e.Seq, e.MAC, e.Keyed
		return nil
	}, func() (uint64, string) { return l.seq, l.lastMAC })
}

// scanEntries decodes lines strictly, checking sequence and Prev linkage.
func scanEntries(r io.Reader, fn func(*Event) error, tail func() (uint64, string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		seq, mac := tail()
		var e Event
		d := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		d.DisallowUnknownFields()
		if err := d.Decode(&e); err != nil {
			return tampered(seq+1, "malformed entry")
		}
		if _, err := d.Token(); err != io.EOF {
			return tampered(seq+1, "trailing data")
		}
		if e.Seq != seq+1 {
			return tampered(seq+1, "sequence gap or reorder")
		}
		if e.Prev != mac {
			return tampered(e.Seq, "broken chain link")
		}
		if err := fn(&e); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return tampered(0, "unreadable: "+err.Error())
	}
	return nil
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// macOf computes the entry MAC over the canonical JSON of e with MAC cleared.
// key == nil selects the unkeyed SHA-256 chain.
func macOf(key []byte, e Event) ([]byte, error) {
	e.MAC = ""
	b, err := json.Marshal(&e)
	if err != nil {
		return nil, err
	}
	if key == nil {
		s := sha256.Sum256(b)
		return s[:], nil
	}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return m.Sum(nil), nil
}

// commit returns hex(HMAC-SHA-256(key, commitLabel)).
func commit(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(commitLabel))
	return hex.EncodeToString(m.Sum(nil))
}

// write finalises e (seq, time, prev, mac), appends and fsyncs it. Caller
// holds l.mu.
func (l *Log) write(key []byte, e Event) (uint64, []byte, error) {
	if l.f == nil {
		return 0, nil, errors.New("audit: log closed")
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.UTC().Round(0)
	e.Seq = l.seq + 1
	e.Prev = l.lastMAC
	e.Keyed = key != nil
	mac, err := macOf(key, e)
	if err != nil {
		return 0, nil, err
	}
	e.MAC = hex.EncodeToString(mac)
	b, err := json.Marshal(&e)
	if err != nil {
		return 0, nil, err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return 0, nil, err
	}
	if err := l.f.Sync(); err != nil {
		return 0, nil, err
	}
	l.seq, l.lastMAC, l.lastKeys = e.Seq, e.MAC, e.Keyed
	return e.Seq, mac, nil
}

// AppendLocked records an event while the vault is locked (no key available):
// SHA-256 chained, Keyed=false. Call Seal after the next unlock.
func (l *Log) AppendLocked(e Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _, err := l.write(nil, e)
	return err
}

// Append records an event MAC'd with key (32 bytes) and returns its seq and
// MAC, which the caller stores as the vault's log head.
func (l *Log) Append(key []byte, e Event) (uint64, []byte, error) {
	if len(key) == 0 {
		return 0, nil, errors.New("audit: empty key")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.write(key, e)
}

// Seal folds pending unkeyed events into the keyed chain by appending a keyed
// "seal" entry whose MAC covers them via Prev. If the newest entry is already
// keyed, nothing is written and the current head is returned.
func (l *Log) Seal(key []byte) (uint64, []byte, error) {
	if len(key) == 0 {
		return 0, nil, errors.New("audit: empty key")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seq > 0 && l.lastKeys {
		mac, err := hex.DecodeString(l.lastMAC)
		return l.seq, mac, err
	}
	return l.write(key, Event{Kind: KindSeal})
}

// RotateKey appends the hand-off entry: kind log-key-rotated, MAC'd under
// oldKey, committing to newKey. Subsequent Append calls must use newKey. The
// returned head is MAC'd under oldKey.
func (l *Log) RotateKey(oldKey, newKey []byte) (uint64, []byte, error) {
	if len(oldKey) == 0 || len(newKey) == 0 {
		return 0, nil, errors.New("audit: empty key")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.write(oldKey, Event{Kind: KindLogKeyRotated, Item: commit(newKey)})
}

// Verify checks the whole log. keys are the log keys oldest..current; the
// first keys[0] MACs the first keyed entries and each log-key-rotated entry
// advances to the next key after checking its commitment. headSeq/headMAC are
// the anchor stored in the vault header (headSeq 0 means none); the entry at
// headSeq must exist and carry exactly headMAC, which detects truncation and
// wholesale rebuilds. Unkeyed entries after the last keyed one are chain-
// checked only. Failures match ErrTampered and identify the first bad seq.
func Verify(path string, keys [][]byte, headSeq uint64, headMAC []byte) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if headSeq == 0 {
				return nil
			}
			return tampered(headSeq, "log file missing")
		}
		return err
	}
	defer f.Close()
	idx := 0
	var seq uint64
	var last string
	headOK := headSeq == 0
	err = scanEntries(f, func(e *Event) error {
		seq, last = e.Seq, e.MAC
		var key []byte
		if e.Keyed {
			if idx >= len(keys) {
				return tampered(e.Seq, "no key available")
			}
			key = keys[idx]
		}
		want, err := macOf(key, *e)
		if err != nil {
			return err
		}
		got, err := hex.DecodeString(e.MAC)
		if err != nil || !hmac.Equal(got, want) {
			return tampered(e.Seq, "MAC mismatch")
		}
		if e.Kind == KindLogKeyRotated {
			if !e.Keyed {
				return tampered(e.Seq, "unkeyed key rotation")
			}
			if idx+1 >= len(keys) {
				return tampered(e.Seq, "rotation without successor key")
			}
			if !hmac.Equal([]byte(e.Item), []byte(commit(keys[idx+1]))) {
				return tampered(e.Seq, "rotation commitment mismatch")
			}
			idx++
		}
		if e.Seq == headSeq {
			if !hmac.Equal(got, headMAC) {
				return tampered(e.Seq, "head MAC mismatch")
			}
			headOK = true
		}
		return nil
	}, func() (uint64, string) { return seq, last })
	if err != nil {
		return err
	}
	if !headOK {
		return tampered(headSeq, "head entry missing (log truncated)")
	}
	return nil
}
