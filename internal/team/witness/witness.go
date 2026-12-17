// Package witness is the team log witness (spec §9.3): a process a team
// admin runs on a host the server operator does not control. It follows
// the whole team log, checks every entry against the §9.1 rules itself,
// and co-signs a tree head only if that head is the Merkle root of the
// log it verified and extends every head it co-signed before. A server
// that shows two inconsistent logs (a fork) therefore needs an honest
// witness to sign both, which it never does.
//
// The witness trusts nothing the server says about state, not even on
// first use (R29): it is pinned to its team's id and genesis entry hash
// (from the witness code, persisted in its directory), and a server that
// serves another genesis raises the alarm.
//
//   - every entry is decoded strictly, must be in canonical form, and is
//     applied with teamlog.Apply to the witness's own state, replayed from
//     genesis and persisted by the witness (never a state from the server);
//   - every leaf is merkle.LeafHash of the received entry bytes (N5), and
//     the head's root must be the root of those leaves;
//   - head sizes and roots come only from signed heads (N2): the server's
//     signed candidate, the witness's own last co-signed head, and a
//     published head whose root it compares with its own log; the
//     consistency proof from its last co-signed head to the new one is
//     checked as well;
//   - the head's chain references (P6-3) have known chain ids of its
//     team, and each chain of its last co-signed head only grew: a
//     consistency proof from the old size to the new one is checked (the
//     witness never sees the records);
//   - the head must carry this team's id and genesis hash (R10, R19), be
//     signed by the state's log node under teamlog.HeadDomain (N1), and
//     its time must be within teamlog.MaxHeadSkew of the witness's own
//     clock, in either direction (R18, N7);
//   - the witness signs only while its key is in the witness set (or, for
//     a witness being replaced, the handover head that needs the old set's
//     quorum, R17), and stops for good once it is no longer needed.
//
// Any rule failure or inconsistency raises the alarm: the witness stops
// signing permanently (the alarm is written to its directory first, so a
// restart does not resume signing), logs the evidence, sends a signed
// proto.Alarm to the server, which delivers it to every team admin, and
// returns ErrAlarm (the command exits non-zero). A head whose time is off
// is only refused (ErrSkew): the witness's own clock may be the wrong one.
//
// Everything it persists (the entries, its last co-signed head, the alarm
// and the server's address and knock key) is written atomically and
// readable by the current user only. Its last co-signed head is written
// before the co-signature is sent, so a crash can never make it sign two
// different heads of the same log.
package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"coffer/internal/secmem"
	fsx "coffer/internal/store"
	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	tstore "coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
)

// Files in the witness directory.
const (
	keyFile     = "witness.key" // Ed25519 seed (32 bytes), user-only
	headFile    = "head"        // last co-signed head (proto.MarshalCoSigned)
	alarmFile   = "alarm"       // the raised alarm: delivered flag + signed alarm
	retiredFile = "retired"     // present once the witness is no longer needed
	serverFile  = "server"      // the server's address, node key and knock key (secret)
	pinFile     = "pin"         // the pinned team id and genesis hash (R29)
	logDir      = "log"         // entry i in log/<i as 20 digits>, as received
	evidenceDir = "evidence"    // a refused entry i in evidence/entry-<i as 20 digits>, as received
	lockFile    = "lock"
)

// Timing.
const (
	// RequestTimeout bounds each request and its response (N9).
	RequestTimeout = 30 * time.Second
	// DefaultPoll is how often Run asks for a new head. The server makes
	// a fresh candidate at least every 4 minutes (server.RepublishAfter),
	// and an honest head must be co-signed within the 15-minute age limit.
	DefaultPoll = 30 * time.Second
)

// AlarmDeliveryWindow is how long Run keeps trying to deliver an
// undelivered alarm before it exits with ErrAlarm (it is sent again at
// every later start). A variable for tests.
var AlarmDeliveryWindow = 10 * time.Minute

// saveHook, when set, runs before each alarm write; an error makes the
// write fail (tests).
var saveHook func() error

// checkChainGrowth is teamlog.CheckChainGrowth; tests replace it to return
// an error that is neither a rollback nor a fork.
var checkChainGrowth = teamlog.CheckChainGrowth

// alarmSaveTries is how often raise tries to write the alarm.
const alarmSaveTries = 3

var (
	// ErrAlarm: the witness raised the alarm and will never sign again.
	ErrAlarm = errors.New("witness: alarm raised; this witness signs nothing any more")
	// ErrRetired: the witness was removed from the witness set and is no
	// longer needed by any quorum; it signs nothing any more.
	ErrRetired = errors.New("witness: removed from the witness set; stopped")
	// ErrSkew: the head's time is more than teamlog.MaxHeadSkew from this
	// host's clock. Transient: not co-signed, no alarm.
	ErrSkew = errors.New("witness: head time is too far from this host's clock (check the clocks)")
	// ErrNotWitness: the key is in no witness set of the log yet.
	// Transient.
	ErrNotWitness = errors.New("witness: this key is not in the team's witness set")
	// ErrNotPinned: no team is pinned yet (Pin, or Run with a witness
	// code); the witness signs nothing until one is.
	ErrNotPinned = errors.New("witness: no team pinned (give a witness code)")
)

// Conn is the connection Step talks over: *transport.Conn, or a test
// double.
type Conn interface {
	ReadFrame() (typ uint16, body []byte, err error)
	WriteFrame(typ uint16, body []byte) error
	SetDeadline(t time.Time) error
}

// setRec is a witness set in force from log size From on.
type setRec struct {
	from  uint64
	epoch uint64
	keys  []ed25519.PublicKey
}

type alarmRec struct {
	reason    string
	signed    []byte // wire.Signed under proto.DomainAlarm, marshalled
	delivered bool
	saved     bool // on disk; until then every Step retries the write
}

// Witness co-signs one team's log heads. Use New, then Step or Run; Close
// releases its directory.
type Witness struct {
	// Now is the clock for head times (nil: time.Now). Tests set it.
	Now func() time.Time
	// Logf receives the log, the alarm evidence included (nil: standard
	// error).
	Logf func(format string, a ...any)

	dir    string
	key    ed25519.PrivateKey
	pub    ed25519.PublicKey
	unlock func()

	mu       sync.Mutex
	st       *teamlog.State // after every verified entry
	leaves   [][32]byte     // of every verified entry, from the received bytes
	sets     []setRec       // witness-set history, oldest first
	signed   *teamlog.CoSigned
	pubSeen  [2]uint64 // a published head (size, and 1 if checked) already compared
	pubRoot  [32]byte
	outgoing bool // the last head it signed was as an outgoing witness
	alarm    *alarmRec
	retired  bool
	srv      *ServerInfo
	pinned   bool
	pinTeam  [16]byte
	pinGen   [32]byte
}

// New opens (creating if needed) the witness directory dir for key and
// loads its persisted state. It takes the directory's lock, so one
// directory has one running witness.
func New(dir string, key ed25519.PrivateKey) (*Witness, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("witness: bad key")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := fsx.Lock(filepath.Join(dir, lockFile))
	if err != nil {
		return nil, err
	}
	w := &Witness{dir: dir, key: key, pub: key.Public().(ed25519.PublicKey), unlock: unlock}
	if err := w.load(); err != nil {
		unlock()
		return nil, err
	}
	// The directory must take writes: an alarm that cannot be saved would
	// not survive a restart. Fail loudly now rather than then.
	if err := tstore.WriteAtomic(w.path("probe"), []byte("ok\n")); err != nil {
		unlock()
		return nil, fmt.Errorf("witness: %s is not writable (an alarm could not be saved): %w", dir, err)
	}
	return w, nil
}

// Close releases the directory. The caller owns (and wipes) the key.
func (w *Witness) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.unlock != nil {
		w.unlock()
		w.unlock = nil
	}
	return nil
}

// Size is the size of the last head the witness co-signed (0: none).
func (w *Witness) Size() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.signed == nil {
		return 0
	}
	return w.signed.Head.Size
}

// Alarmed reports whether the witness has raised the alarm.
func (w *Witness) Alarmed() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.alarm != nil
}

// Server returns the stored server address, node key and knock key (zero
// if none).
func (w *Witness) Server() ServerInfo {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.srv == nil {
		return ServerInfo{}
	}
	return w.srv.clone()
}

func (w *Witness) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Witness) logf(format string, a ...any) {
	if w.Logf != nil {
		w.Logf(format, a...)
		return
	}
	log.Printf(format, a...)
}

func (w *Witness) path(name string) string { return filepath.Join(w.dir, name) }

func (w *Witness) entryPath(i uint64) string {
	return filepath.Join(w.dir, logDir, fmt.Sprintf("%020d", i))
}

// ---- loading ----

// readFile reads a regular file of at most max bytes; secret files must
// be readable by the current user only. A missing file is (nil, nil).
func readFile(path string, max int, secret bool) ([]byte, error) {
	f, err := fsx.OpenRegular(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if secret {
		if err := fsx.CheckPrivate(f); err != nil {
			return nil, err
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("witness: %s is too large", path)
	}
	return b, nil
}

// load reads the alarm, the retired mark, the server info, the last
// co-signed head and the log up to it (entries past it were never signed:
// they are fetched again). The log must replay and give that head's root,
// or the directory is corrupt.
func (w *Witness) load() error {
	b, err := readFile(w.path(alarmFile), 64<<10, false)
	if err != nil {
		return err
	}
	if b != nil {
		d := wire.NewDec(b, 64<<10)
		delivered := d.U8() == 1
		sb := d.Bytes(proto.MaxBodyAlarm)
		if d.Done() != nil {
			// Unreadable, but present: still alarmed.
			w.alarm = &alarmRec{reason: "alarm file unreadable", delivered: true, saved: true}
		} else {
			w.alarm = &alarmRec{signed: sb, delivered: delivered, reason: alarmReason(sb), saved: true}
		}
	}
	if b, err := readFile(w.path(retiredFile), 4096, false); err != nil {
		return err
	} else if b != nil {
		w.retired = true
	}
	if b, err := readFile(w.path(serverFile), 1024, true); err != nil {
		return err
	} else if b != nil {
		srv, err := decodeServer(b, true)
		secmem.Wipe(b)
		if err != nil {
			return fmt.Errorf("witness: %s: %w", serverFile, err)
		}
		w.srv = &srv
	}
	if b, err := readFile(w.path(pinFile), 48, false); err != nil {
		return err
	} else if b != nil {
		if len(b) != 48 {
			return fmt.Errorf("witness: %s: corrupt", pinFile)
		}
		copy(w.pinTeam[:], b[:16])
		copy(w.pinGen[:], b[16:])
		w.pinned = true
	}
	hb, err := readFile(w.path(headFile), proto.MaxCoSigned, false)
	if err != nil || hb == nil {
		return err
	}
	ch, err := proto.UnmarshalCoSigned(hb)
	if err != nil {
		return fmt.Errorf("witness: %s: %w", headFile, err)
	}
	m := ch.Head.Size
	entries := make([]teamlog.Entry, 0, m)
	leaves := make([][32]byte, 0, m)
	for i := uint64(0); i < m; i++ {
		raw, err := readFile(w.entryPath(i), proto.MaxFrame, false)
		if err != nil || raw == nil {
			return fmt.Errorf("witness: local log entry %d missing or unreadable (%v): the directory is corrupt", i, err)
		}
		e, err := teamlog.UnmarshalEntry(raw)
		if err != nil {
			return fmt.Errorf("witness: local log entry %d: %w", i, err)
		}
		entries = append(entries, e)
		leaves = append(leaves, merkle.LeafHash(raw))
	}
	st, err := teamlog.Replay(entries)
	if err != nil {
		return fmt.Errorf("witness: local log does not replay: %w", err)
	}
	if merkle.Root(leaves) != ch.Head.Root || ch.Head.TeamID != st.TeamID || ch.Head.GenesisHash != st.GenesisHash {
		return errors.New("witness: local log does not match the last co-signed head: the directory is corrupt")
	}
	if !w.pinned || st.TeamID != w.pinTeam || st.GenesisHash != w.pinGen {
		return errors.New("witness: local log is not of the pinned team: the directory is corrupt")
	}
	for i, e := range entries {
		w.noteSet(e, uint64(i)+1)
	}
	w.st, w.leaves, w.signed = st, leaves, &ch
	// The state at its last co-signed head leaves it out exactly when it
	// signed that head as an outgoing witness (R17).
	w.outgoing = !w.in(st.Witnesses)
	return nil
}

// noteSet records the witness set an applied genesis or witness-set entry
// puts in force from log size from.
func (w *Witness) noteSet(e teamlog.Entry, from uint64) {
	var keys []ed25519.PublicKey
	switch e.Kind {
	case teamlog.KindGenesis:
		var g teamlog.Genesis
		if g.Unmarshal(e.Body) != nil {
			return
		}
		keys = g.Witnesses
	case teamlog.KindWitnessSet:
		var s teamlog.WitnessSet
		if s.Unmarshal(e.Body) != nil {
			return
		}
		keys = s.Witnesses
	default:
		return
	}
	epoch := uint64(0)
	if n := len(w.sets); n > 0 {
		epoch = w.sets[n-1].epoch + 1
	}
	w.sets = append(w.sets, setRec{from: from, epoch: epoch, keys: keys})
}

// setAt is the witness set in force after the first size entries.
func (w *Witness) setAt(size uint64) (setRec, bool) {
	for i := len(w.sets) - 1; i >= 0; i-- {
		if w.sets[i].from <= size {
			return w.sets[i], true
		}
	}
	return setRec{}, false
}

func (w *Witness) in(keys []ed25519.PublicKey) bool {
	for _, k := range keys {
		if k.Equal(w.pub) {
			return true
		}
	}
	return false
}

// everIn reports whether the key was in any witness set of the log.
func (w *Witness) everIn() bool {
	for _, s := range w.sets {
		if w.in(s.keys) {
			return true
		}
	}
	return false
}

// Pin pins the witness to a team id and genesis entry hash (R29), on disk
// before it is used. Pinning again to the same values is a no-op; to other
// values, an error: a witness directory serves one team for good.
func (w *Witness) Pin(team [16]byte, genesis [32]byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pin(team, genesis)
}

// Pinned returns the pinned team id and genesis hash, if any.
func (w *Witness) Pinned() (team [16]byte, genesis [32]byte, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.pinTeam, w.pinGen, w.pinned
}

func (w *Witness) pin(team [16]byte, genesis [32]byte) error {
	if team == ([16]byte{}) || genesis == ([32]byte{}) {
		return errors.New("witness: pin: empty team id or genesis hash")
	}
	if w.pinned {
		if team != w.pinTeam || genesis != w.pinGen {
			return errors.New("witness: this directory is pinned to another team or genesis (one witness directory per team)")
		}
		return nil
	}
	b := append(team[:], genesis[:]...)
	if err := tstore.WriteAtomic(w.path(pinFile), b); err != nil {
		return err
	}
	w.pinned, w.pinTeam, w.pinGen = true, team, genesis
	return nil
}

// ---- requests ----

// rpc sends one request and reads its response under a deadline: the
// earlier of RequestTimeout and ctx's deadline (N9).
func rpc(ctx context.Context, c Conn, typ uint16, body []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dl := time.Now().Add(RequestTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	if err := c.SetDeadline(dl); err != nil {
		return nil, err
	}
	if err := c.WriteFrame(typ, body); err != nil {
		return nil, err
	}
	rt, rb, err := c.ReadFrame()
	if err != nil {
		return nil, err
	}
	switch rt {
	case proto.Resp(typ):
		return rb, nil
	case proto.TypeError:
		e, err := proto.UnmarshalError(rb)
		if err != nil {
			return nil, fmt.Errorf("witness: bad error response: %w", err)
		}
		return nil, e
	}
	return nil, fmt.Errorf("witness: response type %#x to request %d", rt, typ)
}

// alarmError is a rule failure or inconsistency found by step.
type alarmError struct {
	reason string
	seen   *teamlog.CoSigned
	entry  []byte // the refused entry's bytes, if an entry was refused
	index  uint64
}

func (e *alarmError) Error() string { return e.reason }

func alarmf(seen *teamlog.CoSigned, format string, a ...any) error {
	return &alarmError{reason: fmt.Sprintf(format, a...), seen: seen}
}

// Step runs one round over c: it asks for the server's heads, fetches and
// checks every new entry, checks the published head and the candidate
// against its own log, and co-signs the candidate if every check passes
// (see the package comment). It returns nil after co-signing or when
// there is nothing to sign; ErrAlarm (wrapped with the reason) once the
// alarm is raised, now or before; ErrRetired once the witness is no longer
// needed; any other error is transient (network, ErrSkew, ErrNotWitness,
// a stale candidate) and the next Step retries.
func (w *Witness) Step(ctx context.Context, c Conn) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.alarm != nil {
		if !w.alarm.saved {
			w.saveAlarmRetry()
		}
		if !w.alarm.delivered {
			w.sendAlarm(ctx, c)
		}
		return w.alarmErr()
	}
	if w.retired {
		return ErrRetired
	}
	if !w.pinned {
		return ErrNotPinned
	}
	// Cancelling ctx unblocks a pending read or write.
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	err := w.step(ctx, c)
	var ae *alarmError
	if errors.As(err, &ae) {
		w.raise(ae)
		w.sendAlarm(ctx, c)
		return w.alarmErr()
	}
	return err
}

func (w *Witness) alarmErr() error { return fmt.Errorf("%w: %s", ErrAlarm, w.alarm.reason) }

func (w *Witness) step(ctx context.Context, c Conn) error {
	rb, err := rpc(ctx, c, proto.TypeGetHead, nil)
	if err != nil {
		return err
	}
	hs, err := proto.UnmarshalHeads(rb)
	if err != nil {
		return fmt.Errorf("witness: bad heads response: %w", err)
	}
	var target uint64
	if hs.Candidate != nil {
		target = hs.Candidate.Head.Size
	}
	if hs.Published != nil && hs.Published.Head.Size > target {
		target = hs.Published.Head.Size
	}
	if err := w.fetch(ctx, c, target, hs.Candidate); err != nil {
		return err
	}
	if w.st == nil {
		return nil // no log yet
	}
	// Only a published head with a valid server signature counts as the
	// last published head (N2): an unsigned one must not make a replaced
	// witness eligible as outgoing.
	pubSize, hasPub := uint64(0), false
	if p := hs.Published; p != nil {
		ok, err := w.checkPublished(p)
		if err != nil {
			return err
		}
		if ok {
			pubSize, hasPub = p.Head.Size, true
		}
	}
	if hs.Candidate == nil {
		return nil
	}
	return w.cosign(ctx, c, hs.Candidate, pubSize, hasPub)
}

// fetch fetches, checks and persists the entries up to size target. cand
// (may be nil) is the candidate head, kept as evidence when it covers an
// entry the witness refuses.
func (w *Witness) fetch(ctx context.Context, c Conn, target uint64, cand *teamlog.CoSigned) error {
	for n := uint64(len(w.leaves)); n < target; n = uint64(len(w.leaves)) {
		rb, err := rpc(ctx, c, proto.TypeGetLog, proto.GetLog{From: n, To: target}.Marshal())
		if err != nil {
			return err
		}
		le, err := proto.UnmarshalLogEntries(rb)
		if err != nil {
			return fmt.Errorf("witness: bad log response: %w", err)
		}
		if len(le.Entries) == 0 || uint64(len(le.Entries)) > target-n {
			return fmt.Errorf("witness: log response with %d entries for [%d, %d)", len(le.Entries), n, target)
		}
		for _, raw := range le.Entries {
			if err := w.accept(raw); err != nil {
				var ae *alarmError
				if errors.As(err, &ae) {
					ae.entry, ae.index = raw, uint64(len(w.leaves))
					ae.seen = w.coveringHead(cand, ae.index)
				}
				return err
			}
		}
	}
	return nil
}

// accept checks one entry against the witness's own state and keeps it.
func (w *Witness) accept(raw []byte) error {
	i := uint64(len(w.leaves))
	e, err := teamlog.UnmarshalEntry(raw)
	if err != nil {
		return alarmf(nil, "log entry %d: the server sent an entry that breaks a rule or does not decode: %v", i, err)
	}
	if !bytes.Equal(e.Marshal(), raw) {
		return alarmf(nil, "log entry %d: the server sent an entry that is not in canonical form", i)
	}
	if i == 0 && (e.Kind != teamlog.KindGenesis || teamlog.EntryHash(e.Kind, e.Body) != w.pinGen) {
		return alarmf(nil, "the server's genesis entry is not the pinned one (another team or another log)")
	}
	ns, err := teamlog.Apply(w.st, e)
	if err != nil {
		return alarmf(nil, "log entry %d breaks a rule (the server accepted it): %v", i, err)
	}
	if ns.TeamID != w.pinTeam || ns.GenesisHash != w.pinGen {
		return alarmf(nil, "the server's log is not of the pinned team (team id or genesis hash differ)")
	}
	if err := tstore.WriteAtomic(w.entryPath(i), raw); err != nil {
		return fmt.Errorf("witness: saving log entry %d: %w", i, err)
	}
	w.st = ns
	w.leaves = append(w.leaves, merkle.LeafHash(raw))
	w.noteSet(e, i+1)
	return nil
}

// coveringHead returns cand (without witness signatures) as evidence for
// a refused entry i if it covers i and carries a valid server signature
// by a log node of the witness's state before i; nil otherwise (for the
// genesis there is no state to check it against).
func (w *Witness) coveringHead(cand *teamlog.CoSigned, i uint64) *teamlog.CoSigned {
	if cand == nil || w.st == nil || cand.Head.Size <= i || w.checkServerSig(cand) != nil {
		return nil
	}
	return strip(cand)
}

// checkPublished compares a published head (co-signed by others) with the
// witness's own log: a different root at a size it verified is a fork. A
// head without a valid server signature by a log node of the witness's
// state proves nothing (and an honest old head can fail after a node-set
// change), so it is logged and skipped, never alarmed on (N2: alarms rest
// on signed heads only). It reports whether the head was verified (now or
// earlier).
func (w *Witness) checkPublished(p *teamlog.CoSigned) (bool, error) {
	h := p.Head
	if w.pubSeen == [2]uint64{h.Size, 1} && w.pubRoot == h.Root {
		return true, nil // verified earlier (only verified heads are cached)
	}
	if err := w.checkServerSig(p); err != nil {
		w.logf("witness: ignoring a published head (size %d) without a valid server signature: %v", h.Size, err)
		return false, nil
	}
	seen := strip(p)
	if h.TeamID != w.st.TeamID || h.GenesisHash != w.st.GenesisHash {
		return false, alarmf(seen, "the published head is for another team or log (team id or genesis hash differ)")
	}
	if h.Size == 0 || h.Size > uint64(len(w.leaves)) {
		return false, alarmf(seen, "the published head has size %d, the log has %d entries", h.Size, len(w.leaves))
	}
	if merkle.Root(w.leaves[:h.Size]) != h.Root {
		return false, alarmf(seen, "fork: the published head's root at size %d differs from the log this witness verified", h.Size)
	}
	w.pubSeen, w.pubRoot = [2]uint64{h.Size, 1}, h.Root
	return true, nil
}

// strip returns a copy of ch without witness signatures (alarm evidence).
func strip(ch *teamlog.CoSigned) *teamlog.CoSigned {
	return &teamlog.CoSigned{Head: ch.Head, Server: ch.Server}
}

// cosign checks the candidate and co-signs it.
func (w *Witness) cosign(ctx context.Context, c Conn, cand *teamlog.CoSigned, pubSize uint64, hasPub bool) error {
	h := cand.Head
	seen := strip(cand)
	n := uint64(len(w.leaves))
	// The server's signature first: every alarm below rests on a head the
	// server signed (N2), so the evidence holds against it.
	if err := w.checkServerSig(cand); err != nil {
		return alarmf(seen, "the head's server signature is not valid for the log node: %v", err)
	}
	switch {
	case h.TeamID != w.st.TeamID || h.GenesisHash != w.st.GenesisHash:
		return alarmf(seen, "the head is for another team or log (team id or genesis hash differ)")
	case w.signed != nil && h.Size < w.signed.Head.Size:
		return alarmf(seen, "rollback: the head (size %d) is smaller than the head this witness co-signed (size %d)", h.Size, w.signed.Head.Size)
	case h.Size < n:
		return alarmf(seen, "rollback: the head (size %d) is smaller than the log the server already served (%d entries)", h.Size, n)
	case h.Size != n:
		return fmt.Errorf("witness: head size %d, fetched %d entries", h.Size, n)
	case merkle.Root(w.leaves) != h.Root:
		return alarmf(seen, "fork: the head's root at size %d differs from the log this witness verified", h.Size)
	}
	if s := w.signed; s != nil {
		m := s.Head.Size
		if m == h.Size && s.Head.Root != h.Root {
			return alarmf(seen, "fork: a second root at size %d", m)
		}
		if m < h.Size {
			rb, err := rpc(ctx, c, proto.TypeGetProofs, proto.GetProofs{Size: h.Size, OldSize: m}.Marshal())
			if err != nil {
				return err
			}
			pr, err := proto.UnmarshalProofs(rb)
			if err != nil {
				return fmt.Errorf("witness: bad proofs response: %w", err)
			}
			if err := merkle.VerifyConsistency(m, h.Size, s.Head.Root, h.Root, pr.Consistency); err != nil {
				return alarmf(seen, "fork: no consistency proof from the co-signed head of size %d to size %d: %v", m, h.Size, err)
			}
		}
	}
	// On every candidate, not only when the log grew: a republished head
	// carries the chains as they are now.
	if err := w.checkChains(ctx, c, h, seen); err != nil {
		return err
	}
	now := w.now()
	if t := time.Unix(h.Time, 0); t.After(now.Add(teamlog.MaxHeadSkew)) || t.Before(now.Add(-teamlog.MaxHeadSkew)) {
		return fmt.Errorf("%w: head time %s, this host %s", ErrSkew, t.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}

	// Who may sign: a member of the current witness set, or (R17) a
	// member of the set at the last published head while this head spans
	// exactly one witness change after it (the handover head needs the old
	// set's quorum too).
	outgoing := false
	if !w.in(w.st.Witnesses) {
		old, ok := w.setAt(pubSize)
		outgoing = hasPub && ok && w.in(old.keys) && w.st.WitnessEpoch == old.epoch+1
		if !outgoing {
			if w.everIn() {
				return w.retire("this key is no longer in the witness set and no quorum needs it")
			}
			return ErrNotWitness
		}
	}

	var sig wire.Signed
	if w.signed != nil && w.signed.Head.Equal(h) && w.signed.Server.Signer == cand.Server.Signer {
		sig = w.signed.Witnesses[0] // the same head again: the same signature
	} else {
		sig = wire.Sign(w.key, teamlog.HeadDomain, h.Marshal())
		mine := teamlog.CoSigned{Head: h, Server: cand.Server, Witnesses: []wire.Signed{sig}}
		// On disk before it leaves this host: a restart never signs a
		// head inconsistent with it.
		if err := tstore.WriteAtomic(w.path(headFile), proto.MarshalCoSigned(mine)); err != nil {
			return fmt.Errorf("witness: saving the co-signed head: %w", err)
		}
		w.signed = &mine
	}
	w.outgoing = outgoing
	rb, err := rpc(ctx, c, proto.TypeCoSign, proto.Blob{Data: sig.Marshal()}.Marshal())
	var pe *proto.Error
	if errors.As(err, &pe) && pe.Code == proto.CodeStale {
		return nil // a newer candidate: the next step signs it
	}
	if err != nil {
		return err
	}
	pub, err := proto.UnmarshalPublished(rb)
	if err != nil {
		return fmt.Errorf("witness: bad co-sign response: %w", err)
	}
	if outgoing && pub.Published {
		return w.retire("the handover head this outgoing witness co-signed is published")
	}
	return nil
}

// checkChains checks the chain references of h, a server-signed candidate
// (P6-3): each has a known chain id of the witness's team, and each chain
// of the head it co-signed last is still there and only grew
// (teamlog.CheckChainGrowth: a missing or shorter chain is a rollback,
// another root at the same size a fork). A grown chain needs a consistency
// proof from the old size to the new one, or it is a fork; a chain that
// was empty, or is new, needs none.
func (w *Witness) checkChains(ctx context.Context, c Conn, h teamlog.TreeHead, seen *teamlog.CoSigned) error {
	if err := w.st.CheckChainIDs(h.Chains); err != nil {
		return alarmf(seen, "the head names an unknown chain: %v", err)
	}
	if w.signed == nil {
		return nil
	}
	switch err := checkChainGrowth(w.signed.Head, h); {
	case errors.Is(err, teamlog.ErrChainRollback):
		return alarmf(seen, "chain rollback against the head this witness co-signed: %v", err)
	case errors.Is(err, teamlog.ErrChainFork):
		return alarmf(seen, "chain fork against the head this witness co-signed: %v", err)
	case err != nil:
		return alarmf(seen, "chain check failed against the head this witness co-signed: %v", err)
	}
	next := make(map[[32]byte]chain.Ref, len(h.Chains))
	for _, r := range h.Chains {
		next[r.Shard] = r
	}
	for _, old := range w.signed.Head.Chains {
		r := next[old.Shard] // present and not shorter: CheckChainGrowth
		if old.Size == 0 || r.Size == old.Size {
			continue // nothing to prove from an empty chain; an equal size has an equal root
		}
		rb, err := rpc(ctx, c, proto.TypeChainProofs, proto.ChainProofsReq{Shard: old.Shard, Size: r.Size, OldSize: old.Size}.Marshal())
		if err != nil {
			return err
		}
		pr, err := proto.UnmarshalChainProofs(rb)
		if err != nil {
			return fmt.Errorf("witness: bad chain proofs response: %w", err)
		}
		if err := merkle.VerifyConsistency(old.Size, r.Size, old.Root, r.Root, pr.Consistency); err != nil {
			return alarmf(seen, "chain fork: no consistency proof for chain %x from size %d to %d: %v", old.Shard[:4], old.Size, r.Size, err)
		}
	}
	return nil
}

// checkServerSig checks the candidate's server signature: domain (N1),
// body, and a log node of the witness's state as signer.
func (w *Witness) checkServerSig(ch *teamlog.CoSigned) error {
	s := ch.Server
	if s.Domain != teamlog.HeadDomain || !bytes.Equal(s.Body, ch.Head.Marshal()) {
		return errors.New("not a signature over this head")
	}
	for _, nd := range w.st.Nodes {
		if nd.Role == teamlog.RoleLog && wire.KeyID(nd.Key) == s.Signer {
			return s.Verify(nd.Key)
		}
	}
	return errors.New("signer is not a log node")
}

// retire marks the witness as no longer needed, for good.
func (w *Witness) retire(why string) error {
	w.retired = true
	w.logf("witness: %s; stopping for good", why)
	if err := tstore.WriteAtomic(w.path(retiredFile), []byte(why+"\n")); err != nil {
		w.logf("witness: could not record the retirement: %v", err)
	}
	return ErrRetired
}

// ---- the alarm ----

// raise records the alarm: in memory, in the log (with the evidence) and,
// signed, on disk, before anything is sent. A refused entry's bytes are
// kept in the evidence directory.
func (w *Witness) raise(ae *alarmError) {
	reason, seen := ae.reason, ae.seen
	if len(reason) > proto.MaxAlarmReason {
		reason = reason[:proto.MaxAlarmReason]
	}
	// The alarm names the pinned team (I1): the server delivers it only
	// for its own team, and an alarm on the genesis has no state yet.
	a := proto.Alarm{TeamID: w.pinTeam, Size: uint64(len(w.leaves)), Time: w.now().Unix(), Reason: reason}
	if ae.entry != nil {
		a.HasEntry, a.EntryIndex = true, ae.index
		if e, err := teamlog.UnmarshalEntry(ae.entry); err == nil {
			a.EntryHash = teamlog.EntryHash(e.Kind, e.Body)
		}
		p := filepath.Join(w.dir, evidenceDir, fmt.Sprintf("entry-%020d", ae.index))
		if err := tstore.WriteAtomic(p, ae.entry); err != nil {
			w.logf("witness: could not keep the refused entry as evidence: %v", err)
		} else {
			w.logf("witness: ALARM evidence: refused entry %d (entry hash %x) kept in %s", ae.index, a.EntryHash, p)
		}
	}
	if w.signed != nil {
		if b := proto.MarshalCoSigned(*w.signed); len(b) <= proto.MaxAlarmHead {
			a.Signed = b
		}
	}
	if seen != nil {
		if b := proto.MarshalCoSigned(*seen); len(b) <= proto.MaxAlarmHead {
			a.Seen = b
		}
	}
	signed := wire.Sign(w.key, proto.DomainAlarm, a.Marshal()).Marshal()
	w.alarm = &alarmRec{reason: reason, signed: signed}
	w.logf("witness: ALARM: %s", reason)
	w.logf("witness: ALARM evidence: verified log size %d; last co-signed head %s; presented head %s",
		a.Size, hex.EncodeToString(a.Signed), hex.EncodeToString(a.Seen))
	w.saveAlarmRetry()
}

// saveAlarmRetry writes the alarm, trying alarmSaveTries times. While it is
// unsaved the witness still signs nothing (the alarm is in memory) and
// every Step tries again.
func (w *Witness) saveAlarmRetry() {
	var err error
	for i := 0; i < alarmSaveTries; i++ {
		if err = w.saveAlarm(); err == nil {
			return
		}
	}
	w.logf("witness: COULD NOT RECORD THE ALARM ON DISK (%v): this process signs nothing, "+
		"but a restart would not know of the alarm until it is saved; fix the disk", err)
}

func (w *Witness) saveAlarm() error {
	if saveHook != nil {
		if err := saveHook(); err != nil {
			return err
		}
	}
	var e wire.Enc
	if w.alarm.delivered {
		e.U8(1)
	} else {
		e.U8(0)
	}
	e.Bytes(w.alarm.signed)
	if err := tstore.WriteAtomic(w.path(alarmFile), e.Out()); err != nil {
		return err
	}
	w.alarm.saved = true
	return nil
}

// alarmReason reads the reason back from a signed alarm.
func alarmReason(signed []byte) string {
	s, err := wire.UnmarshalSigned(signed)
	if err != nil {
		return "alarm raised earlier"
	}
	a, err := proto.UnmarshalAlarm(s.Body)
	if err != nil {
		return "alarm raised earlier"
	}
	return a.Reason
}

// sendAlarm sends the alarm to the server (which delivers it to every
// team admin) and records its delivery.
func (w *Witness) sendAlarm(ctx context.Context, c Conn) error {
	if w.alarm == nil || w.alarm.signed == nil {
		return nil
	}
	_, err := rpc(ctx, c, proto.TypeAlarm, proto.Blob{Data: w.alarm.signed}.Marshal())
	if err != nil {
		w.logf("witness: the alarm could not be sent to the server (sent again at the next start): %v", err)
		return err
	}
	w.alarm.delivered = true
	if err := w.saveAlarm(); err != nil {
		w.logf("witness: could not record the alarm's delivery: %v", err)
	}
	w.logf("witness: alarm sent to the server for the team admins")
	return nil
}

// ---- the server: address, node key, knock key ----

// CodePrefix starts every witness code.
const CodePrefix = "coffer-witness-1:"

// ServerInfo is what a witness needs to reach the server: its literal
// IP:port (R22), its pinned node key and the knock key. The knock key
// makes it a secret.
type ServerInfo struct {
	Addr         string
	Node         ed25519.PublicKey
	Knock        []byte
	KnockCreated int64 // Unix seconds; 0 if unknown (from a code)
	// TeamID and Genesis (the genesis entry's teamlog.EntryHash) pin the
	// team (R29): the witness never trusts a genesis on first use.
	TeamID  [16]byte
	Genesis [32]byte
}

func (s ServerInfo) clone() ServerInfo {
	s.Node = bytes.Clone(s.Node)
	s.Knock = bytes.Clone(s.Knock)
	return s
}

func (s ServerInfo) encode(withCreated bool) []byte {
	var e wire.Enc
	e.String(s.Addr)
	e.Fixed(s.Node)
	e.Bytes(s.Knock)
	e.Fixed(s.TeamID[:])
	e.Fixed(s.Genesis[:])
	if withCreated {
		e.U64(uint64(s.KnockCreated))
	}
	return e.Out()
}

func decodeServer(b []byte, withCreated bool) (ServerInfo, error) {
	d := wire.NewDec(b, 512)
	var s ServerInfo
	s.Addr = d.String(64)
	s.Node = ed25519.PublicKey(bytes.Clone(d.Fixed(ed25519.PublicKeySize)))
	s.Knock = bytes.Clone(d.Bytes(64))
	copy(s.TeamID[:], d.Fixed(16))
	copy(s.Genesis[:], d.Fixed(32))
	if withCreated {
		s.KnockCreated = int64(d.U64())
	}
	if err := d.Done(); err != nil {
		return ServerInfo{}, err
	}
	ap, err := netip.ParseAddrPort(s.Addr)
	if err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() {
		return ServerInfo{}, fmt.Errorf("server address %q is not a literal IP:port", s.Addr)
	}
	if !wire.ValidEd25519(s.Node) {
		return ServerInfo{}, errors.New("bad node key")
	}
	if len(s.Knock) != 32 {
		return ServerInfo{}, errors.New("bad knock key")
	}
	if s.TeamID == ([16]byte{}) || s.Genesis == ([32]byte{}) {
		return ServerInfo{}, errors.New("no team id or genesis hash")
	}
	return s, nil
}

// EncodeCode encodes the witness code: CodePrefix, then base64url of the
// server address, node key, knock key, team id and genesis entry hash
// (coffer-server witness-code).
func EncodeCode(s ServerInfo) string {
	return CodePrefix + base64.RawURLEncoding.EncodeToString(s.encode(false))
}

// ParseCode decodes and checks a witness code.
func ParseCode(code string) (ServerInfo, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(code), CodePrefix)
	if !ok {
		return ServerInfo{}, errors.New("witness: not a witness code")
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil {
		return ServerInfo{}, fmt.Errorf("witness: witness code: %w", err)
	}
	defer secmem.Wipe(b)
	s, err := decodeServer(b, false)
	if err != nil {
		return ServerInfo{}, fmt.Errorf("witness: witness code: %w", err)
	}
	return s, nil
}

// setServer stores s (user-only) as the server to talk to. Call with w.mu
// held.
func (w *Witness) setServer(s ServerInfo) error {
	b := s.encode(true)
	defer secmem.Wipe(b)
	if err := tstore.WriteAtomic(w.path(serverFile), b); err != nil {
		return err
	}
	if w.srv != nil {
		secmem.Wipe(w.srv.Knock)
	}
	c := s.clone()
	w.srv = &c
	return nil
}

// DialServer connects to the server as the witness: the knock, TLS 1.3
// with the witness key, the node key pinned.
func DialServer(ctx context.Context, s ServerInfo, key ed25519.PrivateKey) (*transport.Conn, error) {
	node := s.Node
	cfg := transport.ClientTLS(key, func(pub ed25519.PublicKey) error {
		if !pub.Equal(node) {
			return errors.New("witness: the server's node key is not the pinned one")
		}
		return nil
	})
	return transport.Dial(ctx, s.Addr, cfg, s.Knock)
}

// refreshKnock fetches the server's current knock key over c and stores
// it if it is newer, so the witness keeps reaching the server across
// knock rotations (a replaced key stays valid server.KnockGrace).
func (w *Witness) refreshKnock(ctx context.Context, c Conn) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.srv == nil {
		return nil
	}
	rb, err := rpc(ctx, c, proto.TypeKnockKey, nil)
	if err != nil {
		return err
	}
	k, err := proto.UnmarshalWitnessKnock(rb)
	if err != nil {
		return fmt.Errorf("witness: bad knock key response: %w", err)
	}
	defer secmem.Wipe(k.Key)
	if bytes.Equal(k.Key, w.srv.Knock) || k.Created < w.srv.KnockCreated {
		return nil
	}
	s := w.srv.clone()
	defer secmem.Wipe(s.Knock)
	s.Knock, s.KnockCreated = bytes.Clone(k.Key), k.Created
	if err := w.setServer(s); err != nil {
		return err
	}
	w.logf("witness: stored the server's new knock key")
	return nil
}

// Run co-signs until ctx is done, the alarm is raised (ErrAlarm) or the
// witness retires (ErrRetired). srv, if its Addr is set, replaces the
// stored server (it is stored, user-only, for later runs); otherwise the
// stored one is used. Every poll it dials, runs Step and refreshes the
// knock key; transient errors are logged and retried.
func (w *Witness) Run(ctx context.Context, srv ServerInfo, poll time.Duration) error {
	if poll <= 0 {
		poll = DefaultPoll
	}
	w.mu.Lock()
	var err error
	if srv.Addr != "" {
		if err = w.pin(srv.TeamID, srv.Genesis); err == nil {
			err = w.setServer(srv)
		}
	} else if w.srv == nil {
		err = errors.New("witness: no server: give a witness code (--server)")
	}
	w.mu.Unlock()
	if err != nil {
		return err
	}
	var alarmUntil time.Time
	for {
		err := w.round(ctx)
		switch {
		case errors.Is(err, ErrAlarm):
			// Deliver the alarm if it is not yet: retry for a bounded time.
			if w.alarmDelivered() {
				return err
			}
			if alarmUntil.IsZero() {
				alarmUntil = time.Now().Add(AlarmDeliveryWindow)
			} else if !time.Now().Before(alarmUntil) {
				w.logf("witness: giving up delivering the alarm for now (sent again at the next start)")
				return err
			}
		case errors.Is(err, ErrRetired):
			return err
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			w.logf("witness: %v (retrying in %v)", err, poll)
		}
		t := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (w *Witness) alarmDelivered() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.alarm != nil && w.alarm.delivered
}

// round is one Run iteration on a fresh connection.
func (w *Witness) round(ctx context.Context) error {
	w.mu.Lock()
	switch {
	case w.alarm != nil && w.alarm.delivered:
		err := w.alarmErr()
		w.mu.Unlock()
		return err
	case w.retired:
		w.mu.Unlock()
		return ErrRetired
	}
	srv := w.srv.clone()
	w.mu.Unlock()
	defer secmem.Wipe(srv.Knock)

	dctx, cancel := context.WithTimeout(ctx, transport.DialTimeout)
	c, err := DialServer(dctx, srv, w.key)
	cancel()
	if err != nil {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.alarm != nil {
			// The alarm stays undelivered (it is sent again at the next
			// start); the witness still stops with it.
			w.logf("witness: the alarm could not be sent: %v", err)
			return w.alarmErr()
		}
		if errors.Is(err, transport.ErrPeer) && w.outgoing {
			// It co-signed a handover head as an outgoing witness, and the
			// server no longer admits it: the handover head is published.
			return w.retire("the server no longer admits this outgoing witness (handover done)")
		}
		if w.outgoing {
			w.logf("witness: hint: this witness was replaced and co-signed the handover head as the outgoing witness. " +
				"Once that head is published the server refuses it, and the knock key it holds is replaced within " +
				"server.RemovalBatch of the change and lapses server.KnockGrace later, after which dials go unanswered; " +
				"if this keeps failing, the handover is done: stop this witness")
		}
		return err
	}
	defer c.Close()
	err = w.Step(ctx, c)
	if errors.Is(err, ErrAlarm) || errors.Is(err, ErrRetired) || ctx.Err() != nil {
		return err
	}
	// The knock key is refreshed on every connected round, even when the
	// step failed transiently (a long run of skewed heads must not cost
	// the witness the port once the replaced key lapses).
	if kerr := w.refreshKnock(ctx, c); kerr != nil && err == nil {
		err = kerr
	}
	return err
}

// ---- the key ----

// Init creates the witness key in dir (created if missing) as a file
// readable by the current user only, and returns its public key. It
// refuses a directory that already has a key.
func Init(dir string) (ed25519.PublicKey, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(priv)
	seed := priv.Seed()
	defer secmem.Wipe(seed)
	p := filepath.Join(dir, keyFile)
	f, err := fsx.CreatePrivate(p)
	if err != nil {
		return nil, fmt.Errorf("witness: creating the key (does %s already hold a witness?): %w", dir, err)
	}
	if _, err := f.Write(seed); err != nil {
		f.Close()
		os.Remove(p)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(p)
		return nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(p)
		return nil, err
	}
	if err := fsx.SyncDir(dir); err != nil {
		return nil, err
	}
	return pub, nil
}

// LoadKey reads the witness key of dir, which must be readable by the
// current user only. The caller wipes it.
func LoadKey(dir string) (ed25519.PrivateKey, error) {
	seed, err := readFile(filepath.Join(dir, keyFile), ed25519.SeedSize, true)
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("witness: %s: no witness key here (run witness init)", filepath.Join(dir, keyFile))
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Fingerprint is the hex key id (SHA-256) of a witness public key.
func Fingerprint(pub ed25519.PublicKey) string {
	id := wire.KeyID(pub)
	return hex.EncodeToString(id[:])
}
