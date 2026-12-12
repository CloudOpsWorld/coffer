// Package audit implements coffer's tamper-evident audit log.
//
// The log is a file of JSON lines. Every entry carries the MAC of its
// predecessor (Prev) and its own MAC, so the entries form a hash chain.
// While the vault is unlocked, entries are MAC'd with HMAC-SHA-256 under the
// vault's log key (Keyed=true). While it is locked there is no key, so
// entries are chained with plain SHA-256 (Keyed=false); Seal later appends a
// keyed entry whose MAC covers the unkeyed tail through Prev, authenticating
// it retroactively. The newest keyed (seq, MAC) pair is stored in the vault
// header (the "head"), so deleting or rewriting history up to the persisted
// head, or rebuilding the chain without the key, is detected by Verify.
//
// When the vault's log key rotates (Rekey), RotateKey appends an entry of
// kind "log-key-rotated" MAC'd under the OLD key whose Item field commits to
// the new key as hex(HMAC-SHA-256(newKey, "coffer log-key commit v1" || vaultID)); the
// raw key is never written. Later entries chain under the new key.
//
// Integrity scope: the persisted head (seq, MAC in the vault header) anchors
// the log only up to itself. Events after the head (unkeyed events written
// while locked, and keyed events appended since the last vault Save) are
// protected only by the running agent's in-memory tail check (Seal compares
// the file tail with the Log's own seq/MAC) until the next Save moves the head.
//
// Rotation order (crash consistency), so no key is ever lost:
//
//	(a) save the vault holding keys [..,k1,k2] with its current head;
//	(b) RotateKey(k1,k2) is written and fsynced;
//	(c) save the vault again with head = the rotation entry.
//
// A crash after (a) leaves the vault with k2 and a log lacking the rotation
// entry: Verify tolerates one trailing unused key and Seal first completes the
// rotation (entry under k1 committing to k2) and then seals under k2. Nothing
// is ever MAC'd under a retired key other than that hand-off entry. A log that
// holds a rotation entry the vault has no successor key for is an error.
//
// Quarantine: after Quarantine the vault head points into the old file, so
// Seal refuses. Rebase writes a keyed log-rebased entry (second entry of the
// fresh log) committing to the old head and to the quarantined file's name and
// SHA-256, and naming the key it is MAC'd under (Requester = key id, see
// keyID); the caller stores its seq/MAC as the new head. Verify accepts the
// log-quarantined/log-rebased pair only in that position and only keyed, and
// starts the rebased log on the one key whose id matches, so later rotations
// carry verification forward as usual.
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
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"coffer/internal/store"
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
	KindEnrollApprove  = "enroll-approve"  // old machine: transfer slot added (Item: fingerprint)
	KindEnrollComplete = "enroll-complete" // new machine: vault adopted via a transfer slot
	KindRotateRecovery = "rotate-recovery"
	KindRekey          = "rekey"
	KindPasswd         = "passwd"
	KindDeviceUpgrade  = "device-upgrade"  // device slot moved to another backend (Method: from → to)
	KindDevicePIN      = "device-pin"      // presence PIN enrolled or changed (Linux TPM)
	KindSeal           = "seal"            // written by Seal
	KindLogKeyRotated  = "log-key-rotated" // written by RotateKey
	KindLogRecovered   = "log-recovered"   // torn tail dropped by Open
	KindLogQuarantined = "log-quarantined" // first entry of a fresh log after Quarantine
	KindLogRebased     = "log-rebased"     // keyed second entry written by Rebase
)

const (
	commitLabel = "coffer log-key commit v1" // rotation: commits to the NEW key
	keyIDLabel  = "coffer log-key id v1"     // rebase: names the key the entry is MAC'd under
)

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
// the log. For kind log-key-rotated, Item holds the new-key commitment; for
// log-rebased, Requester holds the id (keyID) of the key the entry is MAC'd under.
// Key is omitempty, so entries written before it existed stay canonical.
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
	Key       string    `json:"key,omitempty"` // ssh-sign: key fingerprint (SHA256:...)
	Keyed     bool      `json:"keyed"`
	Prev      string    `json:"prev"`
	MAC       string    `json:"mac"`
}

// Log is an append-only audit log file. It is safe for concurrent use by
// goroutines of one process; the daemon is the only writer.
type Log struct {
	mu                     sync.Mutex
	f                      *os.File
	path                   string
	vaultID                []byte
	seq                    uint64
	lastMAC                string
	lastKeys               bool   // newest entry is keyed
	firstKind              string // kind of entry 1
	firstItem, firstItemID string // Item/ItemID of entry 1
}

// Open opens (creating if needed) the log and positions at its tail. vaultID
// binds key-rotation commitments to the vault. A trailing fragment without
// "\n" (a torn write) is truncated and an unkeyed log-recovered event records
// the dropped byte count and the fragment's SHA-256; complete lines are never
// dropped. Any other malformed content yields an ErrTampered error and the
// file is left untouched (see Quarantine).
func Open(path string, vaultID []byte) (*Log, error) {
	l := &Log{path: path, vaultID: bytes.Clone(vaultID)}
	var frag []byte
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		cut := bytes.LastIndexByte(b, '\n') + 1
		frag = b[cut:]
		if err := l.scan(bytes.NewReader(b[:cut])); err != nil {
			return nil, err
		}
		if len(frag) > 0 {
			if err := os.Truncate(path, int64(cut)); err != nil {
				return nil, err
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	if len(frag) > 0 {
		sum := sha256.Sum256(frag)
		if _, _, err := l.write(nil, Event{Kind: KindLogRecovered, ItemID: hex.EncodeToString(sum[:]), Method: "dropped-bytes=" + strconv.Itoa(len(frag))}); err != nil {
			f.Close()
			return nil, err
		}
	}
	return l, nil
}

// Quarantine moves a log that failed to open aside as
// <path>.tampered-<UTC timestamp> and starts a fresh log at path whose first
// (unkeyed) entry is log-quarantined, recording the old file's name and
// SHA-256. The caller then Opens the new log.
func Quarantine(path string) (string, error) {
	old, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(old)
	np := path + ".tampered-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	if _, err := os.Lstat(np); err == nil {
		return "", errors.New("audit: quarantine target exists")
	}
	if err := store.Rename(path, np); err != nil {
		return "", err
	}
	l, err := Open(path, nil)
	if err != nil {
		return "", err
	}
	defer l.Close()
	_, _, err = l.write(nil, Event{Kind: KindLogQuarantined, Item: filepath.Base(np), ItemID: hex.EncodeToString(sum[:])})
	return np, err
}

func (l *Log) scan(r io.Reader) error {
	return scanEntries(r, func(e *Event) error {
		l.seq, l.lastMAC, l.lastKeys = e.Seq, e.MAC, e.Keyed
		if e.Seq == 1 {
			l.firstKind, l.firstItem, l.firstItemID = e.Kind, e.Item, e.ItemID
		}
		return nil
	}, func() (uint64, string) { return l.seq, l.lastMAC })
}

var errUnterminated = errors.New("unterminated final line")

// splitLines splits on "\n" only (a stray "\r" stays in the line and fails
// the canonical check) and rejects an unterminated final line.
func splitLines(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return 0, nil, errUnterminated
	}
	return 0, nil, nil
}

// scanEntries decodes lines strictly (known fields only, canonical bytes),
// checking sequence and Prev linkage.
func scanEntries(r io.Reader, fn func(*Event) error, tail func() (uint64, string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	sc.Split(splitLines)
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
		if canon, err := json.Marshal(&e); err != nil || !bytes.Equal(canon, sc.Bytes()) {
			return tampered(seq+1, "non-canonical entry")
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
		seq, _ := tail()
		return tampered(seq+1, "unreadable: "+err.Error())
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

// commit returns hex(HMAC-SHA-256(key, commitLabel || vaultID)).
func commit(key, vaultID []byte) string { return labelled(key, commitLabel, vaultID) }

// keyID returns hex(HMAC-SHA-256(key, keyIDLabel || vaultID)): it identifies
// key among the vault's log keys without revealing it.
func keyID(key, vaultID []byte) string { return labelled(key, keyIDLabel, vaultID) }

func labelled(key []byte, label string, vaultID []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label))
	m.Write(vaultID)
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
	// Invalid UTF-8 (e.g. exe paths) would not survive a JSON round trip.
	for _, p := range []*string{&e.Kind, &e.Item, &e.ItemID, &e.Requester, &e.Decision, &e.Method, &e.Key} {
		*p = strings.ToValidUTF8(*p, "\uFFFD")
	}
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
	if e.Seq == 1 {
		l.firstKind, l.firstItem, l.firstItemID = e.Kind, e.Item, e.ItemID
	}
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
// "seal" entry whose MAC covers them via Prev. keys (oldest..current) and the
// vault's persisted head are used to verify the file first: the whole file must
// verify against the head, and its tail must equal this Log's in-memory
// seq/MAC. On any failure nothing is written and an ErrTampered error is
// returned (never seal over unverified history). The seal is MAC'd under the
// key the file is currently on (call RotateKey first if the vault rekeyed). If
// the newest entry is already keyed, nothing is written and the head returned.
func (l *Log) Seal(keys [][]byte, headSeq uint64, headMAC []byte) (uint64, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, nil, errors.New("audit: log closed")
	}
	if len(keys) == 0 {
		return 0, nil, errors.New("audit: no keys")
	}
	res, err := verifyFile(l.path, l.vaultID, keys, headSeq, headMAC)
	if err != nil {
		return 0, nil, err
	}
	idx := res.idx
	if res.seq != l.seq || res.mac != l.lastMAC {
		return 0, nil, tampered(l.seq, "file tail differs from the running log")
	}
	if idx == len(keys)-2 {
		// Pending rotation (vault rekeyed, entry not yet written): complete the
		// hand-off under the old key, then seal under the new one.
		if _, _, err := l.write(keys[idx], Event{Kind: KindLogKeyRotated, Item: commit(keys[idx+1], l.vaultID)}); err != nil {
			return 0, nil, err
		}
		idx++
	} else if l.seq > 0 && l.lastKeys {
		m, err := hex.DecodeString(l.lastMAC)
		return l.seq, m, err
	}
	return l.write(keys[idx], Event{Kind: KindSeal})
}

// Rebase re-anchors a freshly quarantined log. keys are the vault's log keys
// oldest..current; the entry is MAC'd under the current key. It is valid only
// while the log consists solely of the log-quarantined start entry. It appends
// a KEYED log-rebased entry (Decision = old head seq, Method = hex old head
// MAC, Item/ItemID copied from entry 1: the quarantined file's name and
// SHA-256, Requester = keyID of the current key, so Verify knows which key the
// rebased log starts on after later rotations) and returns the new head for
// the vault's SetLogHead.
func (l *Log) Rebase(keys [][]byte, oldHeadSeq uint64, oldHeadMAC []byte) (uint64, []byte, error) {
	if len(keys) == 0 {
		return 0, nil, errors.New("audit: no keys")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, nil, errors.New("audit: log closed")
	}
	if l.seq != 1 || l.firstKind != KindLogQuarantined {
		return 0, nil, errors.New("audit: rebase only valid on a freshly quarantined log")
	}
	res, err := verifyFile(l.path, l.vaultID, keys, 0, nil)
	if err != nil {
		return 0, nil, err
	}
	if res.seq != l.seq || res.mac != l.lastMAC {
		return 0, nil, tampered(l.seq, "file tail differs from the running log")
	}
	cur := keys[len(keys)-1]
	return l.write(cur, Event{
		Kind: KindLogRebased, Item: l.firstItem, ItemID: l.firstItemID, Requester: keyID(cur, l.vaultID),
		Decision: strconv.FormatUint(oldHeadSeq, 10), Method: hex.EncodeToString(oldHeadMAC),
	})
}

// RotateKey appends the hand-off entry: kind log-key-rotated, MAC'd under
// oldKey, committing to newKey (bound to the vault ID given to Open).
// Subsequent Append calls must use newKey. Write this after the vault has been
// saved holding the new key; then save the vault with head = this entry. The
// returned head is MAC'd under oldKey.
func (l *Log) RotateKey(oldKey, newKey []byte) (uint64, []byte, error) {
	if len(oldKey) == 0 || len(newKey) == 0 {
		return 0, nil, errors.New("audit: empty key")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.write(oldKey, Event{Kind: KindLogKeyRotated, Item: commit(newKey, l.vaultID)})
}

// Verify checks the whole log. keys are the log keys oldest..current;
// keys[0] MACs the first keyed entries and each log-key-rotated entry advances
// to the next key after checking its commitment (bound to vaultID). After the
// last entry the key index must be the last key, or the one before it (the
// vault rekeyed but the rotation entry was not written yet); a rotation entry
// whose successor key is missing from keys (crash between RotateKey and vault
// Save) is an error. headSeq/headMAC are the anchor stored in the vault header
// (headSeq 0 means none); the entry at headSeq must exist and carry exactly
// headMAC, which detects truncation and wholesale rebuilds. Entries after the
// head are checked for chain/MAC consistency only. Failures match ErrTampered
// and identify the first bad seq.
func Verify(path string, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte) error {
	_, err := VerifyReport(path, vaultID, keys, headSeq, headMAC)
	return err
}

// Report describes a verified log. Rebased is true when the log starts with
// log-quarantined + keyed log-rebased (history before it lives in the
// quarantined file named by QuarantinedName / QuarantinedSHA256).
type Report struct {
	Entries           int
	Rebased           bool
	QuarantinedName   string
	QuarantinedSHA256 string
}

// VerifyReport is Verify plus a Report of what was verified.
func VerifyReport(path string, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte) (Report, error) {
	res, err := verifyFile(path, vaultID, keys, headSeq, headMAC)
	if err != nil {
		return Report{}, err
	}
	return res.Report, nil
}

type fileResult struct {
	Report
	seq uint64
	mac string
	idx int
}

func verifyFile(path string, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte) (fileResult, error) {
	var res fileResult
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if headSeq == 0 {
				return res, nil
			}
			return res, tampered(headSeq, "log file missing")
		}
		return res, err
	}
	defer f.Close()
	idx := 0
	var seq uint64
	var last, firstKind, firstItem, firstItemID string
	headOK := headSeq == 0
	err = scanEntries(f, func(e *Event) error {
		seq, last = e.Seq, e.MAC
		res.Entries++
		if e.Seq == 2 && e.Kind == KindLogRebased && firstKind == KindLogQuarantined {
			// A rebased log starts on the key named by the rebase entry,
			// which may be older than the current one after later rekeys.
			n := 0
			for i, k := range keys {
				if hmac.Equal([]byte(e.Requester), []byte(keyID(k, vaultID))) {
					idx, n = i, n+1
				}
			}
			if n != 1 {
				return tampered(e.Seq, "log-rebased key id matches no single vault key")
			}
		}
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
		switch e.Kind {
		case KindLogQuarantined:
			if e.Seq != 1 || e.Keyed {
				return tampered(e.Seq, "misplaced log-quarantined entry")
			}
		case KindLogRebased:
			if e.Seq != 2 || !e.Keyed || firstKind != KindLogQuarantined ||
				e.Item != firstItem || e.ItemID != firstItemID {
				return tampered(e.Seq, "misplaced, unkeyed or mismatched log-rebased entry")
			}
			res.Rebased, res.QuarantinedName, res.QuarantinedSHA256 = true, e.Item, e.ItemID
		}
		if e.Seq == 1 {
			firstKind, firstItem, firstItemID = e.Kind, e.Item, e.ItemID
			if e.Kind == KindLogQuarantined && len(keys) > 0 {
				idx = len(keys) - 1 // until a log-rebased entry names its key
			}
		}
		if e.Kind == KindLogKeyRotated {
			if !e.Keyed {
				return tampered(e.Seq, "unkeyed key rotation")
			}
			if idx+1 >= len(keys) {
				return tampered(e.Seq, "rotation entry but no successor key (vault not saved after RotateKey?)")
			}
			if !hmac.Equal([]byte(e.Item), []byte(commit(keys[idx+1], vaultID))) {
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
		return fileResult{}, err
	}
	if !headOK {
		return fileResult{}, tampered(headSeq, "head entry missing (log truncated)")
	}
	if seq > 0 && idx != len(keys)-1 && idx != len(keys)-2 {
		return fileResult{}, tampered(seq, "key list does not match the log's rotations")
	}
	res.seq, res.mac, res.idx = seq, last, idx
	return res, nil
}
