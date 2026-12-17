// Package audit implements coffer's tamper-evident audit log.
//
// The log is a file of JSON lines. Every entry carries the MAC of its
// predecessor (Prev) and its own MAC, so the entries form a hash chain.
// While the vault is unlocked, entries are MAC'd with HMAC-SHA-256 under the
// vault's log key (Keyed=true). While it is locked there is no key, so
// entries are chained with plain SHA-256 (Keyed=false); Seal later appends a
// keyed entry whose MAC covers the unkeyed tail through Prev, so it can no
// longer be edited or dropped unnoticed. That does not authenticate it:
// anyone who can write the file could have appended an unkeyed entry before
// the seal. Verify therefore rejects an unkeyed entry for an item (ItemID set)
// unless it is a refusal (KindDenied), the only one the agent writes, and
// history shows unkeyed entries as unverified, sealed or not (final review
// FR-1). The newest keyed (seq, MAC) pair is stored in the vault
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
// Events never carry secret values; Event has no byte-slice fields. String
// fields are capped at 4 KiB each (marked "…[truncated]"), so one entry
// never exceeds the readers' 1 MiB line limit. A failed append is cut back
// out of the file; a log that cannot be cut back refuses further appends.
// A log that is not rebased starts on the oldest key, so Seal refuses to
// start a fresh log under a vault holding retired keys (quarantine and
// rebase it instead).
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
	"unicode/utf8"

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
	// Team sharing (the agent's team module). Each team use is also sent,
	// signed, to the team server.
	KindTeamRequest  = "team-request"   // asked a scope's admins for access to a team item
	KindTeamApprove  = "team-approve"   // granted a member access (Method: grant, grantee, window)
	KindTeamDeny     = "team-deny"      // declined an access request
	KindTeamRevoke   = "team-revoke"    // revoked a grant
	KindTeamUse      = "team-use"       // opened a team item through a grant (Action: use or copy)
	KindTeamVersion  = "team-version"   // wrote a team item version
	KindTeamAdmit    = "team-admit"     // invited, proposed or co-signed a newcomer's admission
	KindTeamJoin     = "team-join"      // asked to join a team with an invite
	KindTeamFound    = "team-found"     // a step of founding a team
	KindTeamLog      = "team-log"       // proposed or co-signed another governance change
	KindTeamSync     = "team-sync"      // the server's log or head was refused (forged, forked, stale), or the stuck tiers changed (Decision stuck)
	KindTeamAlarm    = "team-alarm"     // a witness alarm arrived (verified), or one was refused
	KindTeamAlert    = "team-alert"     // a server alert arrived (verified; Method: rule, scope, subject fingerprint, item id, count), or one was refused
	KindTeamReshare  = "team-reshare"   // a re-share job done in the background (Action send or derive; Method: senders, sub-share hashes), or one refused
	KindTeamGroupKey = "team-group-key" // a group key job done in the background (Action key or wrap; Method: group, rekey, wraps, re-wraps), or one refused
	KindTeamReset    = "team-reset"     // removed this vault's team identity (Action: reset, or abandon for an active one)
	KindItemLock     = "item-lock"      // item lock set, changed or removed (Action says which); a wrong lock password is KindDenied with Action lock-failed
	KindUICapture    = "ui-capture"     // the desktop app's screen-capture exclusion turned off or on (Action capture-off, capture-on)
)

// Event actions (Event.Action). A TOTP code use is Kind reveal with Action
// "totp"; new kinds exist only where no existing kind fits.
const (
	ActionReveal                = "reveal"
	ActionCaptureOff            = "capture-off" // KindUICapture
	ActionCaptureOn             = "capture-on"  // KindUICapture
	ActionCopy                  = "copy"
	ActionTOTP                  = "totp"
	ActionSSHSign               = "ssh-sign"
	ActionGitCredential         = "git-credential"
	ActionExport                = "export"
	ActionLockSet               = "lock-set"
	ActionLockChange            = "lock-change"
	ActionLockRemove            = "lock-remove"
	ActionLockFailed            = "lock-failed"
	ActionAppUnlockOn           = "app-unlock-on"  // KindPut: one-use unlock through the desktop app allowed
	ActionAppUnlockOff          = "app-unlock-off" // KindPut: no longer allowed
	ActionPut                   = "put"
	ActionDelete                = "delete"
	ActionTypeChange            = "type-change"
	ActionFieldProtectionChange = "field-protection-change"
)

// EntryVersion is the entry format the log writes. Entries without "v" are
// format 1; format 2 adds Field and Action. Once a v2 entry appears, a v1
// entry after it is tampering (downgrade).
const EntryVersion = 2

var entryVersion = EntryVersion // test hook: 0 writes v1 entries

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
// Key, Field, Action and V are omitempty, so entries written before they
// existed stay canonical. Field holds a field name and Action an action name,
// never a value.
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
	Key       string    `json:"key,omitempty"`    // ssh-sign: key fingerprint (SHA256:...)
	Field     string    `json:"field,omitempty"`  // field name for reveal, copy and use; never a value
	Action    string    `json:"action,omitempty"` // what was done (Action*)
	V         int       `json:"v,omitempty"`      // entry format; absent = 1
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
	// stop (optional, OpenStop) is checked before every read of the file
	// by Open, Seal and Rebase.
	stop func() error
	// tailOnly: opened by OpenTail, which read only the last line; such a
	// Log only appends unkeyed entries (keyed writes, Seal and Rebase
	// refuse).
	tailOnly bool
	// maxSize (OpenFresh): every read of the file is capped at it; 0: none.
	maxSize int64
	// broken: a failed write could not be cut back out of the file, so
	// the file holds bytes this Log does not account for; every later
	// write is refused (reopen the log: Open re-reads it).
	broken error
}

// Every reader caps a line at 1 MiB (bufio.Scanner); string fields are
// capped well below that before an entry is MAC'd (audit finding A-05),
// so no single entry can make the log unreadable.
const (
	maxField  = 4096
	truncMark = "…[truncated]"
)

// Test hooks for the write path (A-06). The file is cut back by path: an
// O_APPEND handle cannot truncate on Windows.
var (
	syncFile     = (*os.File).Sync
	truncateFile = os.Truncate
)

// capField cuts s to at most maxField bytes on a rune boundary and marks
// the cut.
func capField(s string) string {
	if len(s) <= maxField {
		return s
	}
	i := maxField
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + truncMark
}

// Open opens (creating if needed) the log and positions at its tail. vaultID
// binds key-rotation commitments to the vault. A trailing fragment without
// "\n" (a torn write) is truncated and an unkeyed log-recovered event records
// the dropped byte count and the fragment's SHA-256; complete lines are never
// dropped. Any other malformed content yields an ErrTampered error and the
// file is left untouched (see Quarantine).
//
// The file is streamed, never read whole, and opened only if it is a
// regular file (openSide, openAppend).
func Open(path string, vaultID []byte) (*Log, error) { return OpenStop(path, vaultID, nil) }

// OpenStop is Open with stop checked before every read of the file, by
// Open and by the Log's later Seal and Rebase: its first non-nil error
// ends the read and is returned as is, never as ErrTampered (so a stopped
// read never leads to a quarantine). The agent stops the log reads of an
// unlock that a lock request has overtaken.
func OpenStop(path string, vaultID []byte, stop func() error) (*Log, error) {
	return openLogChecked(path, vaultID, stop, 0)
}

// MaxFreshLog caps the reads of a log that was just started by Quarantine
// (OpenFresh): such a log holds a log-quarantined entry and a few more
// (rebase, seal, rotation), each under 32 KiB even with every text field
// at its cap, so far less than this.
const MaxFreshLog = 64 << 10

// ErrFreshLogTooLarge: a log opened with OpenFresh (or started by
// Quarantine) is larger than MaxFreshLog, so it is not the log Quarantine
// started (another process put a file at the path after the move). It is
// refused, never read further.
var ErrFreshLogTooLarge = fmt.Errorf("audit: the new log is larger than %d bytes, so it is not the one just started; refused", MaxFreshLog)

// OpenFresh opens the log Quarantine has just started at path. Unlike
// Open, every read of it (here and by the Log's Seal and Rebase) is capped
// at MaxFreshLog: a larger file is ErrFreshLogTooLarge. The caller needs
// no stop for it: the reads are bounded.
func OpenFresh(path string, vaultID []byte) (*Log, error) {
	return openLogChecked(path, vaultID, nil, MaxFreshLog)
}

func openLogChecked(path string, vaultID []byte, stop func() error, maxSize int64) (*Log, error) {
	l, err := openLog(path, vaultID, stop, maxSize)
	if serr := unstopped(err); serr != nil {
		return nil, serr
	}
	return l, err
}

func openLog(path string, vaultID []byte, stop func() error, maxSize int64) (*Log, error) {
	l := &Log{path: path, vaultID: bytes.Clone(vaultID), stop: stop, maxSize: maxSize}
	var fragLen int64
	var fragSum []byte
	r, err := openSide(path)
	switch {
	case err == nil:
		var cut int64
		cut, fragLen, fragSum, err = l.scanFile(r)
		r.Close()
		if err != nil {
			return nil, err
		}
		if fragLen > 0 {
			if err := os.Truncate(path, cut); err != nil {
				return nil, err
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	f, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	l.f = f
	if fragLen > 0 {
		if _, _, err := l.write(nil, Event{Kind: KindLogRecovered, ItemID: hex.EncodeToString(fragSum),
			Method: "dropped-bytes=" + strconv.FormatInt(fragLen, 10)}); err != nil {
			f.Close()
			return nil, err
		}
	}
	return l, nil
}

// maxLine is the longest line a reader accepts (bufio.Scanner bound).
const maxLine = 1 << 20

// OpenTail opens (creating if needed) the log for appending without
// reading it whole: it reads only the last line (at most maxLine bytes
// from the end), strictly decoded, to continue the chain from it. It does
// not verify the log: the next Open and Seal (at unlock) check all of it,
// including what was appended here. The agent uses it to write unkeyed
// entries while the vault is locked, under its lock, so that write never
// costs time linear in the log. A log that does not end in a complete,
// well-formed line is refused (Open's torn-write recovery is left to the
// next unlock). Seal and Rebase refuse a Log opened this way.
func OpenTail(path string, vaultID []byte) (*Log, error) {
	l := &Log{path: path, vaultID: bytes.Clone(vaultID), tailOnly: true}
	r, err := openSide(path)
	switch {
	case err == nil:
		err = l.readTail(r)
		r.Close()
		if err != nil {
			return nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	f, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	l.f = f
	return l, nil
}

// readTail sets the Log's tail (seq, MAC, keyed) from the last line of f.
func (l *Log) readTail(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	if size == 0 {
		return nil
	}
	n := min(size, maxLine+1)
	b := make([]byte, n)
	if m, err := f.ReadAt(b, size-n); m < len(b) {
		if err == nil || err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	if b[len(b)-1] != '\n' {
		return errors.New("audit: the log does not end in a complete line (recovered at the next unlock)")
	}
	b = b[:len(b)-1]
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 && n < size {
		return errors.New("audit: the last line of the log is too long")
	}
	e, err := decodeEntry(b[i+1:], 0)
	if err != nil {
		return err
	}
	l.seq, l.lastMAC, l.lastKeys = e.Seq, e.MAC, e.Keyed
	if e.Seq == 1 {
		l.firstKind, l.firstItem, l.firstItemID = e.Kind, e.Item, e.ItemID
	}
	return nil
}

// scanFile scans the complete lines of the log in f (streamed) and
// measures and hashes the fragment after the last "\n" (a torn write).
// cut is the length of the complete lines.
func (l *Log) scanFile(f *os.File) (cut, fragLen int64, fragSum []byte, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, nil, err
	}
	size := fi.Size()
	if l.maxSize > 0 && size > l.maxSize {
		return 0, 0, nil, ErrFreshLogTooLarge
	}
	if cut, err = lineEnd(f, size, l.stop); err != nil {
		return 0, 0, nil, err
	}
	if err := l.scan(stopReader(io.NewSectionReader(f, 0, cut), l.stop)); err != nil {
		return 0, 0, nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, stopReader(io.NewSectionReader(f, cut, size-cut), l.stop))
	if err != nil {
		return 0, 0, nil, err
	}
	return cut, n, h.Sum(nil), nil
}

// lineEnd returns the offset just after the last "\n" in the first size
// bytes of r (0 if there is none), reading backwards in chunks, each
// after a check of stop (optional).
func lineEnd(r io.ReaderAt, size int64, stop func() error) (int64, error) {
	const chunk = 32 << 10
	buf := make([]byte, chunk)
	for end := size; end > 0; {
		if err := stopErr(stop); err != nil {
			return 0, err
		}
		start := max(end-chunk, 0)
		b := buf[:end-start]
		if n, err := r.ReadAt(b, start); n < len(b) {
			if err == nil || err == io.EOF {
				err = io.ErrUnexpectedEOF // shrank while being read
			}
			return 0, err
		}
		if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
			return start + int64(i) + 1, nil
		}
		end = start
	}
	return 0, nil
}

// renameLog moves the log aside (a variable for tests).
var renameLog = store.Rename

// Quarantine moves a log that failed to open aside as
// <path>.tampered-<UTC timestamp> and starts a fresh log at path whose first
// (unkeyed) entry is log-quarantined, recording the old file's name and
// SHA-256. The caller then Opens the new log.
func Quarantine(path string) (string, error) { return QuarantineStop(path, nil) }

// QuarantineStop is Quarantine with stop checked before every read of the
// old file (as OpenStop); a stopped Quarantine moves nothing. Once the log
// has been moved, the side file's path is returned even with an error.
func QuarantineStop(path string, stop func() error) (string, error) {
	np, _, err := quarantine(path, stop, "", "")
	return np, err
}

// QuarantineStopSum is QuarantineStop that also returns the hex SHA-256 of
// the moved file (as recorded in the fresh log's first entry), so the
// caller can keep its own record of the move (the entry is unkeyed).
func QuarantineStopSum(path string, stop func() error) (string, string, error) {
	return quarantine(path, stop, "", "")
}

// SideSHA256 returns the hex SHA-256 of the regular file at path (never
// through a symlink), checking stop before every read.
func SideSHA256(path string, stop func() error) (string, error) {
	f, err := openSide(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, stopReader(f, stop)); err != nil {
		if serr := unstopped(err); serr != nil {
			return "", serr
		}
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RequarantineStop is QuarantineStop for a log that a quarantine started
// and that was never anchored (UnanchoredFresh): it moves that log aside
// too, but the fresh log's first entry names the EARLIER side file
// (name, sha), so the rebase that follows anchors the earlier side file,
// whose entries keep their history. name and sha must come from the
// caller's own record of the earlier move, never from the log (its first
// entry is unkeyed). The moved log is reported like any quarantine.
func RequarantineStop(path string, stop func() error, name, sha string) (string, error) {
	if name == "" || sha == "" {
		return "", errors.New("audit: requarantine needs the earlier side file")
	}
	np, _, err := quarantine(path, stop, name, sha)
	return np, err
}

func quarantine(path string, stop func() error, firstName, firstSHA string) (string, string, error) {
	f, err := openSide(path)
	if err != nil {
		return "", "", err
	}
	h := sha256.New()
	_, err = io.Copy(h, stopReader(f, stop)) // streamed
	f.Close()
	if serr := unstopped(err); serr != nil {
		return "", "", serr
	}
	if err != nil {
		return "", "", err
	}
	sum := h.Sum(nil)
	np := path + ".tampered-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	if _, err := os.Lstat(np); err == nil {
		return "", "", errors.New("audit: quarantine target exists")
	}
	if err := renameLog(path, np); err != nil {
		return "", "", err
	}
	// Whatever is at path now is read only up to MaxFreshLog: another
	// process may have put a large file there after the move, and no stop
	// applies from here on (a half-done quarantine must not be left).
	// From here on the log is moved: every failure returns the side file
	// too, so the caller can still say where the log went.
	l, err := OpenFresh(path, nil)
	if err != nil {
		return np, hex.EncodeToString(sum[:]), err
	}
	defer l.Close()
	name, id := filepath.Base(np), hex.EncodeToString(sum[:])
	if firstName != "" {
		name, id = firstName, firstSHA
	}
	_, _, err = l.write(nil, Event{Kind: KindLogQuarantined, Item: name, ItemID: id})
	return np, hex.EncodeToString(sum[:]), err
}

// UnanchoredFresh reports whether l is a log a quarantine started that
// was never anchored in the vault: its first entry is log-quarantined, it
// verifies under keys (read with l's stop), and its only keyed entry, if
// any, is its seq-2 log-rebased entry naming the vault head
// (headSeq, headMAC): an unlock that was locked after the move, before or
// during its rebase. Then it returns entry 1's Item and ItemID, which are
// unkeyed: a caller compares them with its own record of the move, never
// uses them as such. Every other log: ok false.
func (l *Log) UnanchoredFresh(keys Keys, headSeq uint64, headMAC []byte) (name, sha string, ok bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil || l.tailOnly || l.firstKind != KindLogQuarantined || l.firstItem == "" || l.firstItemID == "" {
		return "", "", false, nil
	}
	good := true
	wantSeq, wantMAC := strconv.FormatUint(headSeq, 10), hex.EncodeToString(headMAC)
	_, err = verifyPath(l.path, l.vaultID, keys, 0, nil, verifyOpts{stop: l.stop, maxSize: l.maxSize,
		visit: func(e *Event) {
			if e.Keyed && (e.Seq != 2 || e.Kind != KindLogRebased || e.Decision != wantSeq || e.Method != wantMAC) {
				good = false
			}
		}})
	if errors.Is(err, ErrTampered) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if !good {
		return "", "", false, nil
	}
	return l.firstItem, l.firstItemID, true, nil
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

// decodeEntry decodes one line strictly: known fields only, nothing after
// the object, canonical bytes, a known version. seq names the entry in an
// error.
func decodeEntry(line []byte, seq uint64) (Event, error) {
	var e Event
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&e); err != nil {
		return Event{}, tampered(seq, "malformed entry")
	}
	if _, err := d.Token(); err != io.EOF {
		return Event{}, tampered(seq, "trailing data")
	}
	if canon, err := json.Marshal(&e); err != nil || !bytes.Equal(canon, line) {
		return Event{}, tampered(seq, "non-canonical entry")
	}
	if e.V != 0 && e.V != 2 {
		return Event{}, tampered(seq, "unsupported entry version")
	}
	return e, nil
}

// scanEntries decodes lines strictly (known fields only, canonical bytes),
// checking sequence and Prev linkage.
func scanEntries(r io.Reader, fn func(*Event) error, tail func() (uint64, string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	sc.Split(splitLines)
	sawV2 := false
	for sc.Scan() {
		seq, mac := tail()
		e, err := decodeEntry(sc.Bytes(), seq+1)
		if err != nil {
			return err
		}
		switch {
		case e.V == 0 && (e.Field != "" || e.Action != ""):
			return tampered(seq+1, "v1 entry with v2 fields")
		case e.V == 0 && sawV2:
			return tampered(seq+1, "entry version downgrade")
		}
		sawV2 = sawV2 || e.V == 2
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
		if serr := unstopped(err); serr != nil {
			return serr // the reader was stopped: not a verdict on the log
		}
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

// Keys is a vault's log keys, oldest..current, used only through MAC
// (HMAC-SHA-256 of msg under key i), so that a holder can keep the raw
// keys to itself and wipe them while a read or Seal is running (an agent
// locking): from then on MAC fails, and the read or Seal ends with that
// error, passed through as a stop (never as ErrTampered, so it never
// causes a quarantine) and writing nothing. MAC must be CPU-only.
type Keys interface {
	Len() int
	MAC(i int, msg []byte) ([]byte, error)
}

// KeyList is Keys over raw keys the caller owns.
type KeyList [][]byte

// Len returns the number of keys.
func (k KeyList) Len() int { return len(k) }

// MAC returns HMAC-SHA-256(k[i], msg).
func (k KeyList) MAC(i int, msg []byte) ([]byte, error) {
	m := hmac.New(sha256.New, k[i])
	m.Write(msg)
	return m.Sum(nil), nil
}

// macFunc MACs an entry's canonical bytes; nil selects the unkeyed
// SHA-256 chain.
type macFunc func(msg []byte) ([]byte, error)

// rawMAC is the macFunc of key (nil: unkeyed). It is used only while the
// call that was given key runs.
func rawMAC(key []byte) macFunc {
	if key == nil {
		return nil
	}
	return keysMAC(KeyList{key}, 0)
}

// keysMAC is the macFunc of key i of k; a failure of k.MAC (keys wiped)
// is passed through as a stop.
func keysMAC(k Keys, i int) macFunc {
	return func(msg []byte) ([]byte, error) {
		m, err := k.MAC(i, msg)
		if err != nil {
			return nil, &stopped{err}
		}
		return m, nil
	}
}

// macOf computes the entry MAC over the canonical JSON of e with MAC cleared.
// key == nil selects the unkeyed SHA-256 chain.
func macOf(key []byte, e Event) ([]byte, error) { return entryMAC(rawMAC(key), e) }

// entryMAC is macOf under mf (nil: the unkeyed SHA-256 chain).
func entryMAC(mf macFunc, e Event) ([]byte, error) {
	e.MAC = ""
	b, err := json.Marshal(&e)
	if err != nil {
		return nil, err
	}
	if mf == nil {
		s := sha256.Sum256(b)
		return s[:], nil
	}
	return mf(b)
}

// commit returns hex(HMAC-SHA-256(key, commitLabel || vaultID)).
func commit(key, vaultID []byte) string {
	s, _ := labelledBy(KeyList{key}, 0, commitLabel, vaultID)
	return s
}

// keyID returns hex(HMAC-SHA-256(key, keyIDLabel || vaultID)): it identifies
// key among the vault's log keys without revealing it.
func keyID(key, vaultID []byte) string {
	s, _ := labelledBy(KeyList{key}, 0, keyIDLabel, vaultID)
	return s
}

// labelledBy returns hex(HMAC-SHA-256(key i of k, label || vaultID)).
func labelledBy(k Keys, i int, label string, vaultID []byte) (string, error) {
	m, err := keysMAC(k, i)(append([]byte(label), vaultID...))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(m), nil
}

// write finalises e (seq, time, prev, mac), appends and fsyncs it. String
// fields are capped (capField). If the write or fsync fails, the file is
// cut back to its previous size, so no partial or unaccounted entry
// follows; if even that fails the Log is broken (A-06). Caller holds l.mu.
func (l *Log) write(key []byte, e Event) (uint64, []byte, error) {
	return l.writeWith(rawMAC(key), e)
}

// writeWith is write under mf (nil: unkeyed). Caller holds l.mu.
func (l *Log) writeWith(mf macFunc, e Event) (uint64, []byte, error) {
	p, err := l.prepareLocked(mf, []Event{e})
	if err != nil {
		return 0, nil, err
	}
	return l.commitLocked(p)
}

// Pending is a run of entries finalised and MAC'd in memory by Prepare,
// chained after the log's tail as it was then, and not yet written. It
// holds no key: only the lines as they will be written.
type Pending struct {
	l                  *Log
	afterSeq           uint64 // the tail it chains to
	afterMAC           string
	data               []byte // the lines, each ending in "\n"
	seq                uint64 // its last entry
	mac                []byte
	macHex             string
	keyed              bool
	firstKind          string // entry 1's, if the run starts the log
	firstItem, firstID string
	startsLog          bool
}

// Prepare finalises es (in order, each after the previous) under key (nil:
// unkeyed) after the log's current tail, in memory only: no file I/O, and
// key is not kept, so the caller may wipe it before Commit. A tail-only Log
// refuses keyed entries, as Append does.
func (l *Log) Prepare(key []byte, es ...Event) (*Pending, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if key != nil && len(key) == 0 {
		return nil, errors.New("audit: empty key")
	}
	return l.prepareLocked(rawMAC(key), es)
}

// Commit appends and fsyncs what Prepare sealed, as one write, if the
// log's tail is still the one p was prepared after (else it writes nothing
// and fails), and returns the seq and MAC of its last entry. On a failed
// write the file is cut back as for Append.
func (l *Log) Commit(p *Pending) (uint64, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.commitLocked(p)
}

// Then returns p followed by es under key (nil: unkeyed), as one run for
// a single Commit; p itself is unchanged. No I/O, and key is not kept.
func (p *Pending) Then(key []byte, es ...Event) (*Pending, error) {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if key != nil && len(key) == 0 {
		return nil, errors.New("audit: empty key")
	}
	if l.tailOnly && key != nil {
		return nil, errors.New("audit: a log opened at its tail only takes unkeyed entries")
	}
	return l.prepareAfter(p, rawMAC(key), es...)
}

// PrepareRotateKey prepares RotateKey's hand-off entry (see Prepare): MAC'd
// under oldKey, committing to newKey; neither key is kept.
func (l *Log) PrepareRotateKey(oldKey, newKey []byte) (*Pending, error) {
	if len(oldKey) == 0 || len(newKey) == 0 {
		return nil, errors.New("audit: empty key")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prepareLocked(rawMAC(oldKey), []Event{{Kind: KindLogKeyRotated, Item: commit(newKey, l.vaultID)}})
}

// prepareLocked is Prepare under mf. Caller holds l.mu.
func (l *Log) prepareLocked(mf macFunc, es []Event) (*Pending, error) {
	if l.f == nil {
		return nil, errors.New("audit: log closed")
	}
	if l.broken != nil {
		return nil, l.broken
	}
	if l.tailOnly && mf != nil {
		return nil, errors.New("audit: a log opened at its tail only takes unkeyed entries")
	}
	return l.extend(&Pending{l: l, afterSeq: l.seq, afterMAC: l.lastMAC, seq: l.seq, macHex: l.lastMAC}, mf, es)
}

// prepareAfter returns p followed by es under mf, as one run (p itself is
// unchanged). Caller holds l.mu.
func (l *Log) prepareAfter(p *Pending, mf macFunc, es ...Event) (*Pending, error) {
	q := *p
	q.data = bytes.Clone(p.data)
	return l.extend(&q, mf, es)
}

// extend appends es under mf to the run p, chained after its last entry.
func (l *Log) extend(p *Pending, mf macFunc, es []Event) (*Pending, error) {
	if len(es) == 0 {
		return nil, errors.New("audit: no entries")
	}
	p.keyed = mf != nil
	seq, prev := p.seq, p.macHex
	for _, e := range es {
		if e.Time.IsZero() {
			e.Time = time.Now()
		}
		e.Time = e.Time.UTC().Round(0)
		// Invalid UTF-8 (e.g. exe paths) would not survive a JSON round trip.
		for _, f := range []*string{&e.Kind, &e.Item, &e.ItemID, &e.Requester, &e.Decision, &e.Method, &e.Key, &e.Field, &e.Action} {
			*f = capField(strings.ToValidUTF8(*f, "\uFFFD"))
		}
		e.V = entryVersion
		e.Seq = seq + 1
		e.Prev = prev
		e.Keyed = mf != nil
		mac, err := entryMAC(mf, e)
		if err != nil {
			return nil, err
		}
		e.MAC = hex.EncodeToString(mac)
		b, err := json.Marshal(&e)
		if err != nil {
			return nil, err
		}
		p.data = append(append(p.data, b...), '\n')
		if e.Seq == 1 {
			p.startsLog, p.firstKind, p.firstItem, p.firstID = true, e.Kind, e.Item, e.ItemID
		}
		seq, prev, p.mac = e.Seq, e.MAC, mac
	}
	p.seq, p.macHex = seq, prev
	return p, nil
}

// commitLocked is Commit. Caller holds l.mu.
func (l *Log) commitLocked(p *Pending) (uint64, []byte, error) {
	if p == nil || p.l != l {
		return 0, nil, errors.New("audit: entries prepared for another log")
	}
	if l.f == nil {
		return 0, nil, errors.New("audit: log closed")
	}
	if l.broken != nil {
		return 0, nil, l.broken
	}
	if l.seq != p.afterSeq || l.lastMAC != p.afterMAC {
		return 0, nil, errors.New("audit: the log moved on since the entries were prepared")
	}
	fi, err := l.f.Stat()
	if err != nil {
		return 0, nil, err
	}
	size := fi.Size()
	if _, err := l.f.Write(p.data); err != nil {
		return 0, nil, l.rollback(size, err)
	}
	if err := syncFile(l.f); err != nil {
		return 0, nil, l.rollback(size, err)
	}
	l.seq, l.lastMAC, l.lastKeys = p.seq, p.macHex, p.keyed
	if p.startsLog {
		l.firstKind, l.firstItem, l.firstItemID = p.firstKind, p.firstItem, p.firstID
	}
	return p.seq, p.mac, nil
}

// rollback cuts the file back to size after a failed write (err). Caller
// holds l.mu.
func (l *Log) rollback(size int64, err error) error {
	if terr := truncateFile(l.path, size); terr != nil {
		l.broken = fmt.Errorf("audit: a failed write could not be removed from the log (%v); "+
			"no further entries are written until the log is reopened", terr)
		return errors.Join(err, l.broken)
	}
	_ = syncFile(l.f)
	return err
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
//
// A log that is not rebased starts on keys[0] (Verify): so Seal refuses,
// with ErrTampered and writing nothing, to start a log that holds no keyed
// entry yet under more than two keys (one pending rotation is completed as
// usual); the caller quarantines and rebases it, which names the current
// key (audit finding A-07).
func (l *Log) Seal(keys [][]byte, headSeq uint64, headMAC []byte) (uint64, []byte, error) {
	return l.SealWith(KeyList(keys), headSeq, headMAC)
}

// SealWith is Seal with keys used only through Keys: once they are wiped
// it fails with their error (a stop, not ErrTampered), writing nothing.
func (l *Log) SealWith(keys Keys, headSeq uint64, headMAC []byte) (uint64, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, nil, errors.New("audit: log closed")
	}
	n := keys.Len()
	if n == 0 {
		return 0, nil, errors.New("audit: no keys")
	}
	if l.tailOnly {
		return 0, nil, errors.New("audit: seal needs a log opened with Open")
	}
	res, err := verifyPath(l.path, l.vaultID, keys, headSeq, headMAC, verifyOpts{stop: l.stop, maxSize: l.maxSize})
	if err != nil {
		return 0, nil, err
	}
	idx := res.idx
	if res.seq != l.seq || res.mac != l.lastMAC {
		return 0, nil, tampered(l.seq, "file tail differs from the running log")
	}
	if res.keyed == 0 && !res.Rebased && n > 2 {
		return 0, nil, tampered(l.seq+1, fmt.Sprintf("log holds no keyed entry but the vault has %d log keys: rebase it", n))
	}
	if idx == n-2 {
		// Pending rotation (vault rekeyed, entry not yet written): complete the
		// hand-off under the old key, then seal under the new one. Both
		// entries are MAC'd before either is written.
		c, err := labelledBy(keys, idx+1, commitLabel, l.vaultID)
		if err != nil {
			return 0, nil, err
		}
		rot, err := l.prepareLocked(keysMAC(keys, idx), []Event{{Kind: KindLogKeyRotated, Item: c}})
		if err != nil {
			return 0, nil, err
		}
		run, err := l.prepareAfter(rot, keysMAC(keys, idx+1), Event{Kind: KindSeal})
		if err != nil {
			return 0, nil, err
		}
		return l.commitLocked(run)
	} else if l.seq > 0 && l.lastKeys {
		m, err := hex.DecodeString(l.lastMAC)
		return l.seq, m, err
	}
	return l.writeWith(keysMAC(keys, idx), Event{Kind: KindSeal})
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
	return l.RebaseWith(KeyList(keys), oldHeadSeq, oldHeadMAC)
}

// RebaseWith is Rebase with keys used only through Keys (see SealWith).
func (l *Log) RebaseWith(keys Keys, oldHeadSeq uint64, oldHeadMAC []byte) (uint64, []byte, error) {
	n := keys.Len()
	if n == 0 {
		return 0, nil, errors.New("audit: no keys")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return 0, nil, errors.New("audit: log closed")
	}
	if l.tailOnly {
		return 0, nil, errors.New("audit: rebase needs a log opened with Open")
	}
	if l.seq != 1 || l.firstKind != KindLogQuarantined {
		return 0, nil, errors.New("audit: rebase only valid on a freshly quarantined log")
	}
	res, err := verifyPath(l.path, l.vaultID, keys, 0, nil, verifyOpts{stop: l.stop, maxSize: l.maxSize})
	if err != nil {
		return 0, nil, err
	}
	if res.seq != l.seq || res.mac != l.lastMAC {
		return 0, nil, tampered(l.seq, "file tail differs from the running log")
	}
	kid, err := labelledBy(keys, n-1, keyIDLabel, l.vaultID)
	if err != nil {
		return 0, nil, err
	}
	return l.writeWith(keysMAC(keys, n-1), Event{
		Kind: KindLogRebased, Item: l.firstItem, ItemID: l.firstItemID, Requester: kid,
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
	seq   uint64
	mac   string
	idx   int
	keyed int // keyed entries
}

func verifyFile(path string, vaultID []byte, keys [][]byte, headSeq uint64, headMAC []byte) (fileResult, error) {
	return verifyPath(path, vaultID, KeyList(keys), headSeq, headMAC, verifyOpts{})
}

// verifyOpts are verifyEntries' internal options.
type verifyOpts struct {
	// anyEndKey: the log may end on any of keys (rotations in it are still
	// checked). Side logs predate later rekeys of the vault, so the end-key
	// rule of the current log does not fit them.
	anyEndKey bool
	// visit is called with each entry once the entry itself has passed every
	// check. The verdict on the whole log comes only when verifyEntries
	// returns: a caller keeps what it saw only if that is nil.
	visit func(*Event)
	// stop (optional) is checked before every read (stopReader).
	stop func() error
	// maxSize (optional): reading more than this many bytes is
	// ErrFreshLogTooLarge (capReader).
	maxSize int64
}

// verifyPath verifies the log file at path; a missing file is an empty log.
func verifyPath(path string, vaultID []byte, keys Keys, headSeq uint64, headMAC []byte, o verifyOpts) (fileResult, error) {
	f, err := openSide(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if headSeq == 0 {
				return fileResult{}, nil
			}
			return fileResult{}, tampered(headSeq, "log file missing")
		}
		return fileResult{}, err
	}
	defer f.Close()
	return verifyEntries(capReader(stopReader(f, o.stop), o.maxSize), vaultID, keys, headSeq, headMAC, o)
}

// verifyEntries is Verify over the log read from r.
func verifyEntries(r io.Reader, vaultID []byte, keys Keys, headSeq uint64, headMAC []byte, o verifyOpts) (fileResult, error) {
	var res fileResult
	idx := 0
	var seq uint64
	var last, firstKind, firstItem, firstItemID string
	headOK := headSeq == 0
	err := scanEntries(r, func(e *Event) error {
		seq, last = e.Seq, e.MAC
		res.Entries++
		if e.Seq == 2 && e.Kind == KindLogRebased && firstKind == KindLogQuarantined {
			// A rebased log starts on the key named by the rebase entry,
			// which may be older than the current one after later rekeys.
			n := 0
			for i := range keys.Len() {
				kid, err := labelledBy(keys, i, keyIDLabel, vaultID)
				if err != nil {
					return err
				}
				if hmac.Equal([]byte(e.Requester), []byte(kid)) {
					idx, n = i, n+1
				}
			}
			if n != 1 {
				return tampered(e.Seq, "log-rebased key id matches no single vault key")
			}
		}
		var mf macFunc
		if e.Keyed {
			res.keyed++
			if idx >= keys.Len() {
				return tampered(e.Seq, "no key available")
			}
			mf = keysMAC(keys, idx)
		}
		want, err := entryMAC(mf, *e)
		if err != nil {
			return err
		}
		got, err := hex.DecodeString(e.MAC)
		if err != nil || !hmac.Equal(got, want) {
			return tampered(e.Seq, "MAC mismatch")
		}
		if !e.Keyed && e.ItemID != "" && e.Kind != KindDenied && !bookkeeping(e.Kind) {
			// The agent writes an item's entry unkeyed only for a refusal
			// (KindDenied); anything else unkeyed for an item was written
			// by someone without the log key (final review FR-1).
			return tampered(e.Seq, "unkeyed entry for an item that is not a refusal")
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
			if e.Kind == KindLogQuarantined && keys.Len() > 0 {
				idx = keys.Len() - 1 // until a log-rebased entry names its key
			}
		}
		if e.Kind == KindLogKeyRotated {
			if !e.Keyed {
				return tampered(e.Seq, "unkeyed key rotation")
			}
			if idx+1 >= keys.Len() {
				return tampered(e.Seq, "rotation entry but no successor key (vault not saved after RotateKey?)")
			}
			c, err := labelledBy(keys, idx+1, commitLabel, vaultID)
			if err != nil {
				return err
			}
			if !hmac.Equal([]byte(e.Item), []byte(c)) {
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
		if o.visit != nil {
			o.visit(e)
		}
		return nil
	}, func() (uint64, string) { return seq, last })
	if err != nil {
		return fileResult{}, err
	}
	if !headOK {
		return fileResult{}, tampered(headSeq, "head entry missing (log truncated)")
	}
	if seq > 0 && !o.anyEndKey && idx != keys.Len()-1 && idx != keys.Len()-2 {
		return fileResult{}, tampered(seq, "key list does not match the log's rotations")
	}
	res.seq, res.mac, res.idx = seq, last, idx
	return res, nil
}
