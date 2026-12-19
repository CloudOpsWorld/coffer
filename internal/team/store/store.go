// Package store is the team server's on-disk storage: the team log, tree
// heads, item versions (W encrypted under the storage key), their
// re-share epochs (sub-shares, frozen senders and share records), access
// requests, grants (pending and complete) and their releases, mailboxes,
// invites, audit events, the knock keys, the knock rotation due time,
// the outbox of undelivered notices and the applied settings (settings.go).
//
// Every write is atomic and durable: the data goes to a new user-only temp
// file in the target's directory, is fsynced, renamed over the target, and
// the directory is fsynced (spec Review Focus 2). A crash therefore leaves
// either the old file or the whole new one; leftover temp files are removed
// by Open and never read. Every object is its own file, so appending never
// rewrites earlier data.
//
// The store checks no rules: the server does, before writing. Its own
// guarantees are crash consistency, compare-and-swap on an item's current
// version (PutVersion), one approval per approver in a grant, no release
// recorded for a revoked grant, and W and the knock keys encrypted at rest with AES-256-GCM
// under the storage key, bound to their place (team, item, version).
package store

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"coffer/internal/secmem"
	fsx "coffer/internal/store"
	"coffer/internal/team/chain"
	"coffer/internal/team/flagset"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

var (
	ErrConflict = errors.New("store: the current version is not the expected one")
	ErrNotFound = errors.New("store: not found")
	ErrExists   = errors.New("store: already exists")
	ErrRevoked  = errors.New("store: grant revoked")
	ErrCorrupt  = errors.New("store: corrupt or unreadable data")
	ErrNoKey    = errors.New("store: no storage key set")
	ErrFull     = errors.New("store: quota reached")
	ErrExpired  = errors.New("store: expired")
	// ErrComplete refuses to delete a complete grant (DropGrant, P6-16).
	ErrComplete = errors.New("store: a complete grant is never deleted")
	// ErrNotWritten marks a write that failed before anything reached its
	// place (PutVersion): the old state is intact. Any other write error
	// may have left the new data in place (after the rename).
	ErrNotWritten = errors.New("store: nothing was written")
)

// Kill points of an atomic write (tests).
const (
	pointTemp   = "temp"   // the temp file is written, not yet fsynced
	pointSync   = "sync"   // the temp file is fsynced and closed
	pointRename = "rename" // the temp file is renamed over the target
)

// testHook, when set, is called at each kill point with the open temp file
// (pointTemp only) and the temp path. An error simulates a crash there: the
// write stops at once and nothing is cleaned up.
var testHook func(point string, f *os.File, tmp string) error

// mailDirSync syncs a mailbox's directory after a removal (a var for
// tests).
var mailDirSync = fsx.SyncDir

const tempPrefix = ".tmp-"

func isTemp(name string) bool { return strings.HasPrefix(name, tempPrefix) }

// Caps on what the store reads back.
const (
	// maxVersionFile is the largest version file: ids and V, the signed
	// version, sealed W, the def, and MaxShares holder ids with records.
	maxVersionFile = 16 + 16 + 8 + 4 + items.MaxSignedVersion + 4 + proto.MaxW + 64 + 4 + items.MaxShareDef +
		4 + items.MaxShares*(32+4+items.MaxSignedShare)
	maxSmallFile = 64 << 10
	// maxGrantFile caps one stored approval of a grant: the signed
	// approval and its reason envelopes (items.MaxEnvelopesSize, about
	// 80 KiB).
	maxGrantFile = 128 << 10
	// maxGrantMeta caps a grant's metadata file: with the group id and
	// rekey of a grant to a group.
	maxGrantMeta = 16 + 16 + 32 + 8 + 4 + 4 + proto.MaxScope + 8 + 8 + 16 + 4
	// maxRequestFile caps a stored request: its time, the signed request
	// and every reason envelope.
	maxRequestFile = 8 + 4 + proto.MaxBodyPostRequest + 4 + items.MaxEnvelopesSize
)

// MaxPendingGrants caps the pending (incomplete) grants the store holds;
// MaxRequests caps the stored requests, and MaxRequestsPerMember one
// requester's share of them (1/64), so one member cannot fill the store
// and block every other member's requests.
const (
	MaxPendingGrants     = 4096
	MaxRequests          = 4096
	MaxRequestsPerMember = 64
)

// The caps in force (tests lower them).
var (
	pendingCap   = MaxPendingGrants
	requestCap   = MaxRequests
	memberReqCap = MaxRequestsPerMember
)

// ErrMemberRequests: the requester holds MaxRequestsPerMember stored
// requests already.
var ErrMemberRequests = fmt.Errorf("%w: too many stored requests from this member", ErrFull)

// storedRequest is a stored request's time and requester (its signer).
type storedRequest struct {
	created   int64
	requester [32]byte
}

// Version is one stored item version: the author's signed version body as
// accepted by the server, its epoch-0 share def and share records, and W
// in the clear in memory only. All of it is one version file, written in
// one atomic step.
type Version struct {
	TeamID [16]byte
	ItemID [16]byte
	V      uint64
	Signed []byte // wire.Signed of the version body
	W      []byte
	Def    []byte              // items.ShareDef of epoch 0
	Shares map[[32]byte][]byte // holder key id → wire.Signed items.ShareRecord of epoch 0
}

// StoredApproval is one approval of a grant: the signed approval and its
// reason key sealed to each recipient (items.EncodeEnvelopes list; R40a),
// opaque to the store.
type StoredApproval struct {
	Signed    []byte
	Envelopes []byte
}

// Grant is a stored grant: its metadata (written with the first approval:
// RequestID is the request it answers),
// its approvals in arrival order, and its state. NotAfter is the earliest
// NotAfter of its approvals as the caller reported it; Created is when
// the first approval was stored (Unix seconds). Complete means the
// server found it had the approvals it needs (MarkComplete). Count is the
// number of approvals (PendingGrants fills it and leaves Approvals nil).
// Uses counts the recorded releases of W.
type Grant struct {
	ID, ItemID [16]byte
	RequestID  [16]byte
	Grantee    [32]byte
	// Group is the grantee group of a grant to a group (zero: a grant to
	// a person), GroupRekey the group key's rekey its approvals are sealed
	// to.
	Group      [16]byte
	GroupRekey uint32
	V          uint64
	Epoch      uint32
	Scope      string
	NotAfter   int64
	Approvals  []StoredApproval
	Count      int
	Complete   bool
	Created    int64
	Uses       uint32
	Revoked    bool
	EditUsed   bool
}

// Release is one recorded release of W (spec §9.4: the server records each
// release so removals can flag exactly what a person obtained).
type Release struct {
	Member [32]byte
	V      uint64
	Time   int64
}

// Mail is one mailbox item.
type Mail struct {
	Seq  uint64
	Kind uint8
	Body []byte
}

// KnockKey is one knock key, its creation time (Unix seconds) and the log
// size when it was made (0: before genesis), so a restart can tell whether
// a removal happened after it.
type KnockKey struct {
	Key     []byte
	Created int64
	LogSize uint64
}

// Out is one queued notice: mail the server owes a member and retries
// until it is delivered (or the member is gone).
type Out struct {
	Member [32]byte
	Kind   uint8
	Tag    [16]byte
	Body   []byte
}

// MaxOutbox caps a member's queued notices.
const MaxOutbox = 1024

type outKey struct {
	member [32]byte
	kind   uint8
	tag    [16]byte
}

type grantMeta struct {
	item     [16]byte
	request  [16]byte
	grantee  [32]byte
	group    [16]byte
	rekey    uint32
	v        uint64
	epoch    uint32
	scope    string
	notAfter int64
	created  int64
	n        int // approvals
	complete bool
	uses     uint32
	revoked  bool
	editUsed bool
	// rewraps indexes the grant's re-wrap files by rekey (groups.go:
	// HasRewraps answers from it, with no file read).
	rewraps map[uint32]bool
}

// mailEntry is one held mailbox item and its sender (zero: the server).
type mailEntry struct {
	seq  uint64
	crit bool
	kind uint8
	tag  uint8 // the sender's class of the item (an alert's rule), 0 for none
	from [32]byte
	// pending: its file is being written, outside s.mu (DeliverTagged).
	// It counts toward the caps but is not served, evicted or acked past
	// until written (Ack stops at it; DropFrom may take it out).
	pending bool
}

// mailbox is a member's held items (ascending seq, those being written
// included: pending) and the next sequence number, which never goes back.
type mailbox struct {
	next    uint64
	entries []mailEntry
	from    map[[32]byte]int // held items per non-zero sender
	// acked is the highest bound Ack applied since Open: an item evicted
	// by a delivery whose write then failed is put back only above it.
	acked uint64
	// dropGen counts DropFrom calls since Open, and dropped holds, per
	// (sender, kind), the count after its last one: an item evicted by a
	// delivery whose write then failed is not put back when its (sender,
	// kind) was dropped meanwhile (review m4: DropFrom cannot see it).
	dropGen uint64
	dropped map[dropKey]uint64
}

// dropKey is what DropFrom drops: a sender's items of a kind.
type dropKey struct {
	from [32]byte
	kind uint8
}

func (mb *mailbox) add(e mailEntry) {
	mb.entries = append(mb.entries, e)
	mb.add0(e)
}

// add0 counts e, already placed in entries, toward its sender.
func (mb *mailbox) add0(e mailEntry) {
	if e.from != ([32]byte{}) {
		if mb.from == nil {
			mb.from = make(map[[32]byte]int)
		}
		mb.from[e.from]++
	}
}

func (mb *mailbox) forget(e mailEntry) {
	if e.from != ([32]byte{}) {
		if mb.from[e.from]--; mb.from[e.from] <= 0 {
			delete(mb.from, e.from)
		}
	}
}

type invite struct {
	notAfter   int64
	used       bool
	usedAt     int64    // Unix seconds, once used
	joiner     [32]byte // the newcomer's key id, once used
	admittedAt int64    // Unix seconds a MemberAdd for joiner was appended (0: not yet)
	inviter    [32]byte // the approval's signer
	knockID    [32]byte // knock.KeyID of the invite's knock key
	approval   []byte   // the inviting admin's signed approval
	knock      []byte   // the invite's knock key, sealed under the storage key
}

// Store is a team server's storage directory. Its methods are safe for
// concurrent use; one Store holds an exclusive lock on its directory.
type Store struct {
	dir    string
	unlock func()

	mu     sync.Mutex
	key    []byte
	aead   cipher.AEAD
	logN   uint64
	items  map[[16]byte]uint64
	grants map[[16]byte]*grantMeta
	pendN  int // grants not complete
	// groupDone indexes the complete grants by group (never deleted, as
	// a complete grant is not; final review M2): a group's walk costs its
	// own grants, not every grant stored.
	groupDone map[[16]byte]map[[16]byte]struct{}
	reqs      map[[16]byte]storedRequest
	reqN      map[[32]byte]int // stored requests per requester
	mail      map[[32]byte]*mailbox
	audit     map[[32]byte]uint64 // next audit sequence number
	auditB    map[[32]byte]uint64 // audit bytes held
	inv       map[[32]byte]invite
	out       map[outKey]bool
	outN      map[[32]byte]int
	pend      map[[32]byte]PendingEntry
	epochs    map[epochKey]*epochState
	groups    map[[16]byte]*groupState
	// settings indexes the latest applied setting of each target (settings.go).
	settings map[settingKey]*settingState
	// The rotation flags (flags.go): each once (flagAll), ordered by
	// scope (flagSets: all; flagOpen: those not resolved), the open ones'
	// keys by item (flagByItem); flagN is the next flags file's number,
	// flagSteps the flags FlagPage visited (tests).
	flagAll    map[flagKey]chain.Flag
	flagMade   map[flagKey]int64 // when each was stored (the latest of its adds; 0: not known): PruneFlags, Minor 7
	flagSets   map[string]*flagset.Set
	flagOpen   map[string]*flagset.Set
	flagByItem map[[16]byte][]flagKey
	flagN      uint64
	flagSteps  int
	flagPrune  *FlagPrune // the planned prune not finished yet, if any (PlanFlagPrune)

	chainLeaves [][32]byte // the Merkle leaf of each chain record, in order
}

// Open opens (creating if needed) the store in dir, takes its lock,
// removes leftover temp files and indexes what is there. A gap in the log
// is ErrCorrupt.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := fsx.Lock(filepath.Join(dir, "store"))
	if err != nil {
		return nil, err
	}
	s := &Store{
		dir: dir, unlock: unlock,
		items:     make(map[[16]byte]uint64),
		grants:    make(map[[16]byte]*grantMeta),
		groupDone: make(map[[16]byte]map[[16]byte]struct{}),
		reqs:      make(map[[16]byte]storedRequest),
		reqN:      make(map[[32]byte]int),
		mail:      make(map[[32]byte]*mailbox),
		audit:     make(map[[32]byte]uint64),
		auditB:    make(map[[32]byte]uint64),
		out:       make(map[outKey]bool),
		outN:      make(map[[32]byte]int),
		inv:       make(map[[32]byte]invite),
		pend:      make(map[[32]byte]PendingEntry),
		epochs:    make(map[epochKey]*epochState),
		groups:    make(map[[16]byte]*groupState),

		settings:   make(map[settingKey]*settingState),
		flagAll:    make(map[flagKey]chain.Flag),
		flagMade:   make(map[flagKey]int64),
		flagSets:   make(map[string]*flagset.Set),
		flagOpen:   make(map[string]*flagset.Set),
		flagByItem: make(map[[16]byte][]flagKey),
	}
	if err := s.index(); err != nil {
		unlock()
		return nil, err
	}
	return s, nil
}

// Close releases the directory lock and wipes the storage key.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil {
		secmem.Wipe(s.key)
		s.key, s.aead = nil, nil
	}
	s.unlock()
	return nil
}

// SetStorageKey sets the 32-byte key that protects W and the knock keys at
// rest. The store keeps its own copy.
func (s *Store) SetStorageKey(k []byte) error {
	if len(k) != 32 {
		return errors.New("store: the storage key must be 32 bytes")
	}
	kc := slices.Clone(k)
	blk, err := aes.NewCipher(kc)
	if err != nil {
		return err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil {
		secmem.Wipe(s.key)
	}
	s.key, s.aead = kc, g
	return nil
}

// ---- paths and file primitives ----

func num(n uint64) string { return fmt.Sprintf("%020d", n) }

func parseNum(name string) (uint64, bool) {
	if len(name) != 20 {
		return 0, false
	}
	n, err := strconv.ParseUint(name, 10, 64)
	return n, err == nil
}

func (s *Store) logPath(i uint64) string { return filepath.Join(s.dir, "log", num(i)) }

func (s *Store) versionPath(item [16]byte, v uint64) string {
	return filepath.Join(s.dir, "items", hex.EncodeToString(item[:]), num(v))
}

func (s *Store) grantDir(id [16]byte) string {
	return filepath.Join(s.dir, "grants", hex.EncodeToString(id[:]))
}

func (s *Store) mailPath(m [32]byte, seq uint64) string {
	return filepath.Join(s.dir, "mail", hex.EncodeToString(m[:]), num(seq))
}

// writeAtomic writes data to path atomically and durably (see the package
// comment). The file is readable by the current user only.
func writeAtomic(path string, data []byte) (err error) {
	_, err = writeAtomicR(path, data)
	return err
}

// writeAtomicR is writeAtomic that also reports whether the rename over
// path happened: on an error with renamed false, path is unchanged.
func writeAtomicR(path string, data []byte) (renamed bool, err error) {
	dir := filepath.Dir(path)
	if err := ensureDir(dir); err != nil {
		return false, err
	}
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return false, err
	}
	tmp := filepath.Join(dir, tempPrefix+hex.EncodeToString(rnd[:]))
	f, err := fsx.CreatePrivate(tmp)
	if err != nil {
		return false, err
	}
	crashed := false
	defer func() {
		if err != nil && !crashed {
			f.Close()
			os.Remove(tmp)
		}
	}()
	hook := func(point string, f *os.File) error {
		if testHook == nil {
			return nil
		}
		if herr := testHook(point, f, tmp); herr != nil {
			crashed = true
			return herr
		}
		return nil
	}
	if _, err = f.Write(data); err != nil {
		return false, err
	}
	if err = hook(pointTemp, f); err != nil {
		f.Close()
		return false, err
	}
	if err = f.Sync(); err != nil {
		return false, err
	}
	if err = f.Close(); err != nil {
		return false, err
	}
	if err = hook(pointSync, nil); err != nil {
		return false, err
	}
	if err = fsx.Rename(tmp, path); err != nil {
		return false, err
	}
	if err = hook(pointRename, nil); err != nil {
		return true, err
	}
	return true, fsx.SyncDir(dir)
}

// WriteAtomic is writeAtomic for other team processes that keep their own
// small files (the witness): atomic, durable, readable by the current user
// only, creating missing parent directories.
func WriteAtomic(path string, data []byte) error { return writeAtomic(path, data) }

// ensureDir creates dir (and its parents) if missing, fsyncing each parent
// that gained an entry.
func ensureDir(dir string) error {
	if fi, err := os.Stat(dir); err == nil {
		if !fi.IsDir() {
			return fmt.Errorf("store: %s is not a directory", dir)
		}
		return nil
	}
	parent := filepath.Dir(dir)
	if parent != dir {
		if err := ensureDir(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return fsx.SyncDir(parent)
}

// readFile reads a regular file of at most max bytes. A missing file is
// ErrNotFound; an oversized one ErrCorrupt.
// replaceWait bounds how long a read waits for a replace of its file to
// end (writeAtomic's rename takes well under a millisecond).
const replaceWait = 2 * time.Second

// openWhileReplaced opens path for reading, waiting (at most replaceWait)
// while a writer replaces it: on Windows an open during the replace fails
// with a sharing violation (transientOpenErr). Any other error, or one
// that lasts, is returned as it is.
func openWhileReplaced(path string) (*os.File, error) {
	deadline := time.Now().Add(replaceWait)
	for {
		f, err := fsx.OpenRegular(path)
		if err == nil || !transientOpenErr(err) || time.Now().After(deadline) {
			return f, err
		}
		time.Sleep(time.Millisecond)
	}
}

func readFile(path string, max int) ([]byte, error) {
	f, err := openWhileReplaced(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("%w: %s is too large", ErrCorrupt, path)
	}
	return b, nil
}

// names lists the entries of dir that are not temp files (none if dir is
// missing).
func names(dir string) ([]string, error) {
	des, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, d := range des {
		if !isTemp(d.Name()) {
			out = append(out, d.Name())
		}
	}
	return out, nil
}

// countSeq checks that the numbered files of dir are exactly 0..n-1 and
// returns n.
func countSeq(dir, prefix string) (uint64, error) {
	ns, err := names(dir)
	if err != nil {
		return 0, err
	}
	seen := make(map[uint64]bool)
	for _, n := range ns {
		rest, ok := strings.CutPrefix(n, prefix)
		if !ok {
			continue
		}
		i, ok := parseNum(rest)
		if !ok {
			return 0, fmt.Errorf("%w: unexpected file %s", ErrCorrupt, filepath.Join(dir, n))
		}
		seen[i] = true
	}
	for i := uint64(0); i < uint64(len(seen)); i++ {
		if !seen[i] {
			return 0, fmt.Errorf("%w: %s: entry %d missing", ErrCorrupt, dir, i)
		}
	}
	return uint64(len(seen)), nil
}

// index removes temp files and rebuilds the in-memory indexes.
func (s *Store) index() error {
	err := filepath.WalkDir(s.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if isTemp(d.Name()) {
			return os.RemoveAll(p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if s.logN, err = countSeq(filepath.Join(s.dir, "log"), ""); err != nil {
		return err
	}
	if err := s.indexChain(); err != nil {
		return err
	}
	if err := s.checkChainHead(); err != nil {
		return err
	}
	if err := s.eachHexDir("items", 16, func(id []byte, dir string) error {
		ns, err := names(dir)
		if err != nil {
			return err
		}
		var max uint64
		for _, n := range ns {
			if v, ok := parseNum(n); ok && v > max {
				max = v
			}
		}
		if max > 0 {
			s.items[[16]byte(id)] = max
		}
		return nil
	}); err != nil {
		return err
	}
	if err := s.indexEpochs(); err != nil { // after the items: it may rewrite version files
		return err
	}
	if err := s.eachHexDir("grants", 16, s.indexGrant); err != nil {
		return err
	}
	if err := s.indexRequests(); err != nil {
		return err
	}
	if err := s.eachHexDir("audit", 32, func(id []byte, dir string) error {
		n, err := countSeq(dir, "")
		if err != nil {
			return err
		}
		var total uint64
		for i := uint64(0); i < n; i++ {
			fi, err := os.Lstat(filepath.Join(dir, num(i)))
			if err != nil {
				return err
			}
			total += uint64(fi.Size())
		}
		s.audit[[32]byte(id)] = n
		s.auditB[[32]byte(id)] = total
		return nil
	}); err != nil {
		return err
	}
	if err := s.eachHexDir("mail", 32, s.indexMailbox); err != nil {
		return err
	}
	if err := s.eachHexDir("outbox", 32, func(id []byte, dir string) error {
		ns, err := names(dir)
		if err != nil {
			return err
		}
		for _, n := range ns {
			k, ok := parseOutName(n)
			if !ok {
				return fmt.Errorf("%w: unexpected outbox file %s", ErrCorrupt, n)
			}
			k.member = [32]byte(id)
			s.out[k] = true
			s.outN[k.member]++
		}
		return nil
	}); err != nil {
		return err
	}
	ns, err := names(filepath.Join(s.dir, "invites"))
	if err != nil {
		return err
	}
	for _, n := range ns {
		h, err := hex.DecodeString(n)
		if err != nil || len(h) != 32 {
			return fmt.Errorf("%w: unexpected invite file %s", ErrCorrupt, n)
		}
		b, err := readFile(filepath.Join(s.dir, "invites", n), maxInviteFile)
		if err != nil {
			return fmt.Errorf("%w: invite %s", ErrCorrupt, n)
		}
		iv, err := decodeInvite(b)
		if err != nil {
			return fmt.Errorf("%w: invite %s: %v", ErrCorrupt, n, err)
		}
		s.inv[[32]byte(h)] = iv
	}
	if err := s.indexGroups(); err != nil { // after the grants: it cleans their re-wraps
		return err
	}
	if err := s.indexSettings(); err != nil {
		return err
	}
	if err := s.indexFlags(); err != nil {
		return err
	}
	return s.indexPending()
}

// eachHexDir calls f for each subdirectory of dir/sub named by the hex of
// an n-byte id.
func (s *Store) eachHexDir(sub string, n int, f func(id []byte, dir string) error) error {
	ns, err := names(filepath.Join(s.dir, sub))
	if err != nil {
		return err
	}
	for _, name := range ns {
		id, err := hex.DecodeString(name)
		if err != nil || len(id) != n {
			return fmt.Errorf("%w: unexpected entry %s in %s", ErrCorrupt, name, sub)
		}
		if err := f(id, filepath.Join(s.dir, sub, name)); err != nil {
			return err
		}
	}
	return nil
}

// ---- secrets at rest ----

func (s *Store) seal(plain, aad []byte) ([]byte, error) {
	if s.aead == nil {
		return nil, ErrNoKey
	}
	out := make([]byte, 12, 12+len(plain)+16)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return s.aead.Seal(out, out[:12], plain, aad), nil
}

func (s *Store) open(sealed, aad []byte) ([]byte, error) {
	if s.aead == nil {
		return nil, ErrNoKey
	}
	if len(sealed) < 12+16 {
		return nil, ErrCorrupt
	}
	p, err := s.aead.Open(nil, sealed[:12], sealed[12:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot decrypt (wrong storage key, or moved data)", ErrCorrupt)
	}
	return p, nil
}

func wAAD(team, item [16]byte, v uint64) []byte {
	var e wire.Enc
	e.Fixed([]byte("coffer-server/W"))
	e.Fixed(team[:])
	e.Fixed(item[:])
	e.U64(v)
	return e.Out()
}

var knockAAD = []byte("coffer-server/knock-keys")

// ---- log and heads ----

// AppendLog appends e (already accepted by teamlog.Apply) and returns its
// index. The stored bytes are e.Marshal(), which for a strictly decoded
// entry are the received bytes.
func (s *Store) AppendLog(e teamlog.Entry) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.logN
	if err := writeAtomic(s.logPath(i), e.Marshal()); err != nil {
		return 0, err
	}
	s.logN++
	return i, nil
}

// LogLen is the number of entries in the log.
func (s *Store) LogLen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logN
}

// LogRange returns entries [from, to).
func (s *Store) LogRange(from, to uint64) ([]teamlog.Entry, error) {
	return s.LogRangeBudget(from, to, -1)
}

// LogRangeBudget returns entries [from, to), stopping before the first
// entry past the first that would take the total of (marshalled size + 4)
// over budget (budget < 0: no limit). It reads no entry it does not return.
func (s *Store) LogRangeBudget(from, to uint64, budget int) ([]teamlog.Entry, error) {
	s.mu.Lock()
	n := s.logN
	s.mu.Unlock()
	if from > to || to > n {
		return nil, ErrNotFound
	}
	limited := budget >= 0
	var out []teamlog.Entry
	for i := from; i < to; i++ {
		p := s.logPath(i)
		if limited && len(out) > 0 {
			fi, err := os.Lstat(p)
			if err != nil {
				return nil, fmt.Errorf("%w: log entry %d: %v", ErrCorrupt, i, err)
			}
			if fi.Size()+4 > int64(budget) {
				break
			}
		}
		b, err := readFile(p, proto.MaxFrame)
		if err != nil {
			return nil, fmt.Errorf("%w: log entry %d: %v", ErrCorrupt, i, err)
		}
		e, err := teamlog.UnmarshalEntry(b)
		if err != nil {
			return nil, fmt.Errorf("%w: log entry %d: %v", ErrCorrupt, i, err)
		}
		budget -= len(b) + 4
		out = append(out, e)
	}
	return out, nil
}

// PutHead stores the newest published head.
func (s *Store) PutHead(ch teamlog.CoSigned) error {
	return writeAtomic(filepath.Join(s.dir, "heads", "latest"), proto.MarshalCoSigned(ch))
}

// Head returns the newest published head (ErrNotFound if none).
func (s *Store) Head() (teamlog.CoSigned, error) {
	b, err := readFile(filepath.Join(s.dir, "heads", "latest"), proto.MaxCoSigned)
	if err != nil {
		return teamlog.CoSigned{}, err
	}
	ch, err := proto.UnmarshalCoSigned(b)
	if err != nil {
		return teamlog.CoSigned{}, fmt.Errorf("%w: head: %v", ErrCorrupt, err)
	}
	return ch, nil
}

// PutHandoverHead keeps a handover head (one spanning a witness change,
// R17/R20) for good: joiners and clients that are behind walk them.
func (s *Store) PutHandoverHead(ch teamlog.CoSigned) error {
	return writeAtomic(filepath.Join(s.dir, "heads", "handover-"+num(ch.Head.Size)), proto.MarshalCoSigned(ch))
}

// HandoverHeads returns every handover head, by size.
func (s *Store) HandoverHeads() ([]teamlog.CoSigned, error) {
	dir := filepath.Join(s.dir, "heads")
	ns, err := names(dir)
	if err != nil {
		return nil, err
	}
	slices.Sort(ns)
	var out []teamlog.CoSigned
	for _, n := range ns {
		if !strings.HasPrefix(n, "handover-") {
			continue
		}
		b, err := readFile(filepath.Join(dir, n), proto.MaxCoSigned)
		if err != nil {
			return nil, err
		}
		ch, err := proto.UnmarshalCoSigned(b)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrCorrupt, n, err)
		}
		out = append(out, ch)
	}
	return out, nil
}

// ---- versions ----

// PutVersion stores ver as the item's new current version, if the current
// version is expectPrev (0: the item must not exist) and ver.V is
// expectPrev+1; otherwise ErrConflict. The check and the write are one
// step under the store's lock (compare-and-swap, N11). W is encrypted
// under the storage key, bound to (team, item, V).
func (s *Store) PutVersion(ver Version, expectPrev uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.items[ver.ItemID] != expectPrev || ver.V != expectPrev+1 {
		return fmt.Errorf("%w (%w)", ErrConflict, ErrNotWritten)
	}
	sw, err := s.seal(ver.W, wAAD(ver.TeamID, ver.ItemID, ver.V))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotWritten, err)
	}
	if renamed, err := writeAtomicR(s.versionPath(ver.ItemID, ver.V), encodeVersionFile(ver, sw)); err != nil {
		if !renamed {
			return fmt.Errorf("%w: %w", ErrNotWritten, err)
		}
		return err // the version file may be in place (load reads it)
	}
	s.items[ver.ItemID] = ver.V
	s.resolveFlagsLocked(ver.ItemID, ver.V)
	return nil
}

// encodeVersionFile is a version file: ids and V, the signed version,
// sealed W (sw), the epoch-0 def and the records by ascending holder.
func encodeVersionFile(ver Version, sw []byte) []byte {
	var e wire.Enc
	e.Fixed(ver.TeamID[:])
	e.Fixed(ver.ItemID[:])
	e.U64(ver.V)
	e.Bytes(ver.Signed)
	e.Bytes(sw)
	e.Bytes(ver.Def)
	holders := sortedKeys(ver.Shares)
	e.U32(uint32(len(holders)))
	for _, h := range holders {
		e.Fixed(h[:])
		e.Bytes(ver.Shares[h])
	}
	return e.Out()
}

// CurrentVersion returns the item's current version (ErrNotFound if the
// item does not exist), with W decrypted.
func (s *Store) CurrentVersion(item [16]byte) (Version, error) {
	s.mu.Lock()
	v := s.items[item]
	s.mu.Unlock()
	if v == 0 {
		return Version{}, ErrNotFound
	}
	return s.GetVersion(item, v)
}

// CurrentV returns the item's current version number (0: none).
func (s *Store) CurrentV(item [16]byte) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.items[item]
}

// GetVersion returns version v of item, with W decrypted.
func (s *Store) GetVersion(item [16]byte, v uint64) (Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ver, sw, err := s.readVersionLocked(item, v)
	if err != nil {
		return Version{}, err
	}
	// The AAD uses the requested item and version, so a file copied to
	// another place does not open.
	if ver.W, err = s.open(sw, wAAD(ver.TeamID, item, v)); err != nil {
		return Version{}, err
	}
	return ver, nil
}

// readVersionLocked reads and decodes version v of item; W stays sealed
// (sw). s.mu is held.
func (s *Store) readVersionLocked(item [16]byte, v uint64) (ver Version, sw []byte, err error) {
	if v == 0 || v > s.items[item] {
		return Version{}, nil, ErrNotFound
	}
	b, err := readFile(s.versionPath(item, v), maxVersionFile)
	if err != nil {
		return Version{}, nil, err
	}
	d := wire.NewDec(b, maxVersionFile)
	copy(ver.TeamID[:], d.Fixed(16))
	copy(ver.ItemID[:], d.Fixed(16))
	ver.V = d.U64()
	ver.Signed = d.Bytes(items.MaxSignedVersion)
	sw = d.Bytes(proto.MaxW + 64)
	ver.Def = d.Bytes(items.MaxShareDef)
	n := d.U32()
	if n > items.MaxShares {
		d.Fail(ErrCorrupt)
	}
	ver.Shares = make(map[[32]byte][]byte, n)
	var prev []byte
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		h := d.Fixed(32)
		rec := d.Bytes(items.MaxSignedShare)
		if d.Err() != nil { // a failed decoder returns nil: no [32]byte(nil)
			break
		}
		if prev != nil && bytes.Compare(prev, h) >= 0 {
			d.Fail(ErrCorrupt)
			break
		}
		prev = h
		ver.Shares[[32]byte(h)] = rec
	}
	if err := d.Done(); err != nil || ver.ItemID != item || ver.V != v {
		return Version{}, nil, fmt.Errorf("%w: version file of %x v%d", ErrCorrupt, item, v)
	}
	return ver, sw, nil
}

// ShareEpoch returns the current complete share epoch of version v of
// item: 0 until a re-share completes (CompleteEpoch).
func (s *Store) ShareEpoch(item [16]byte, v uint64) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v == 0 || v > s.items[item] {
		return 0, ErrNotFound
	}
	if es := s.epochs[epochKey{item, v}]; es != nil {
		return es.current, nil
	}
	return 0, nil
}

// ShareRecord returns the def of epoch of version v of item and holder's
// signed record in it. Only the current complete epoch is served: an epoch
// in progress, a superseded one or a missing record is ErrNotFound.
func (s *Store) ShareRecord(item [16]byte, v uint64, epoch uint32, holder [32]byte) (def, rec []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, curDef := uint32(0), []byte(nil)
	if es := s.epochs[epochKey{item, v}]; es != nil {
		cur, curDef = es.current, es.curDef
	}
	if epoch != cur {
		return nil, nil, ErrNotFound
	}
	if epoch > 0 {
		if v == 0 || v > s.items[item] {
			return nil, nil, ErrNotFound
		}
		r, err := readFile(s.recordPath(item, v, epoch, holder), maxSmallFile)
		if err != nil {
			return nil, nil, err
		}
		return slices.Clone(curDef), r, nil
	}
	ver, _, err := s.readVersionLocked(item, v)
	if err != nil {
		return nil, nil, err
	}
	r, ok := ver.Shares[holder]
	if !ok {
		return nil, nil, ErrNotFound
	}
	return ver.Def, r, nil
}

// CurrentDef returns the current complete epoch of version v of item and
// its def (epoch 0: the def stored with the version).
func (s *Store) CurrentDef(item [16]byte, v uint64) (uint32, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if es := s.epochs[epochKey{item, v}]; es != nil && es.current > 0 {
		if v == 0 || v > s.items[item] {
			return 0, nil, ErrNotFound
		}
		return es.current, slices.Clone(es.curDef), nil
	}
	ver, _, err := s.readVersionLocked(item, v)
	if err != nil {
		return 0, nil, err
	}
	return 0, ver.Def, nil
}

// ---- grants ----
//
// A grant is the directory grants/<id>: "meta" (its metadata, written
// with the first approval), one file per approval ("a-" and its number,
// from 0), "complete" once it has the approvals it needs, and the
// release records and flags of a complete grant. The first approval's
// file is written before the meta, so a crash between them leaves a
// directory without meta, which Open removes: no grant.

func encodeGrantMeta(g Grant) []byte {
	var e wire.Enc
	e.Fixed(g.ItemID[:])
	e.Fixed(g.RequestID[:])
	e.Fixed(g.Grantee[:])
	e.U64(g.V)
	e.U32(g.Epoch)
	e.String(g.Scope)
	e.U64(uint64(g.NotAfter))
	e.U64(uint64(g.Created))
	// The group and its rekey follow only for a grant to a group, so a
	// personal grant's file is byte-for-byte what earlier versions wrote.
	if g.Group != ([16]byte{}) {
		e.Fixed(g.Group[:])
		e.U32(g.GroupRekey)
	}
	return e.Out()
}

func decodeGrantMeta(b []byte) (*grantMeta, error) {
	d := wire.NewDec(b, maxGrantMeta)
	m := &grantMeta{}
	copy(m.item[:], d.Fixed(16))
	copy(m.request[:], d.Fixed(16))
	copy(m.grantee[:], d.Fixed(32))
	m.v = d.U64()
	m.epoch = d.U32()
	m.scope = d.String(proto.MaxScope)
	m.notAfter = int64(d.U64())
	m.created = int64(d.U64())
	if d.Err() == nil && len(b) > 16+16+32+8+4+4+len(m.scope)+8+8 {
		copy(m.group[:], d.Fixed(16))
		m.rekey = d.U32()
		if d.Err() == nil && m.group == ([16]byte{}) {
			d.Fail(wire.ErrTrailing) // a group tail names a group
		}
	}
	return m, d.Done()
}

func encodeApproval(a StoredApproval) []byte {
	var e wire.Enc
	e.Bytes(a.Signed)
	e.Bytes(a.Envelopes)
	return e.Out()
}

// approvalPath is the file of a grant's i-th approval.
func (s *Store) approvalPath(id [16]byte, i int) string {
	return filepath.Join(s.grantDir(id), "a-"+num(uint64(i)))
}

// indexGrant indexes one grant directory (Open). A directory without its
// meta or without an approval holds no grant and is removed.
func (s *Store) indexGrant(id []byte, dir string) error {
	n, err := countSeq(dir, "a-")
	if err != nil {
		return err
	}
	b, err := readFile(filepath.Join(dir, "meta"), maxGrantMeta)
	if errors.Is(err, ErrNotFound) || (err == nil && n == 0) {
		return removeDir(dir) // the first approval never completed
	}
	if err != nil {
		return fmt.Errorf("%w: grant %x: %v", ErrCorrupt, id, err)
	}
	m, err := decodeGrantMeta(b)
	if err != nil {
		return fmt.Errorf("%w: grant %x meta: %v", ErrCorrupt, id, err)
	}
	m.n = int(n)
	uses, err := countSeq(dir, "r-")
	if err != nil {
		return err
	}
	m.uses = uint32(uses)
	_, err = os.Stat(filepath.Join(dir, "complete"))
	m.complete = err == nil
	_, err = os.Stat(filepath.Join(dir, "revoked"))
	m.revoked = err == nil
	_, err = os.Stat(filepath.Join(dir, "edit-used"))
	m.editUsed = err == nil
	s.grants[[16]byte(id)] = m
	if !m.complete {
		s.pendN++
	} else {
		s.indexDone([16]byte(id), m)
	}
	return nil
}

// indexDone adds the complete grant id to groupDone (a group grant
// only). s.mu held.
func (s *Store) indexDone(id [16]byte, m *grantMeta) {
	if m.group == ([16]byte{}) {
		return
	}
	set := s.groupDone[m.group]
	if set == nil {
		set = make(map[[16]byte]struct{})
		s.groupDone[m.group] = set
	}
	set[id] = struct{}{}
}

// removeDir deletes dir as one step: it is renamed to a temp name first
// (Open removes leftover temp entries), so a crash never leaves it half
// deleted.
func removeDir(dir string) error {
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	parent := filepath.Dir(dir)
	tmp := filepath.Join(parent, tempPrefix+hex.EncodeToString(rnd[:]))
	if err := fsx.Rename(dir, tmp); err != nil {
		return err
	}
	if err := fsx.SyncDir(parent); err != nil {
		return err
	}
	return os.RemoveAll(tmp)
}

// AddApproval stores approval a of grant id and returns the grant's
// approval count. The first approval also writes the grant's metadata
// from g (ItemID, RequestID, Grantee, Group, GroupRekey, V, Epoch, Scope, NotAfter,
// Created); a later
// one lowers the stored NotAfter to g.NotAfter if that is earlier. It
// returns ErrExists for an approval by a signer the grant already holds,
// and ErrFull for a new grant past MaxPendingGrants pending ones. The
// store checks no other rule.
func (s *Store) AddApproval(id [16]byte, g Grant, a StoredApproval) (n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sa, err := wire.UnmarshalSigned(a.Signed)
	if err != nil {
		return 0, fmt.Errorf("store: approval: %w", err)
	}
	b := encodeApproval(a)
	if len(b) > maxGrantFile {
		return 0, fmt.Errorf("store: approval of %d bytes", len(b))
	}
	m, ok := s.grants[id]
	if !ok {
		if s.pendN >= pendingCap {
			return 0, ErrFull
		}
		if err := writeAtomic(s.approvalPath(id, 0), b); err != nil {
			return 0, err
		}
		if err := writeAtomic(filepath.Join(s.grantDir(id), "meta"), encodeGrantMeta(g)); err != nil {
			return 0, err
		}
		s.grants[id] = &grantMeta{item: g.ItemID, request: g.RequestID, grantee: g.Grantee, group: g.Group, rekey: g.GroupRekey, v: g.V, epoch: g.Epoch, scope: g.Scope,
			notAfter: g.NotAfter, created: g.Created, n: 1}
		s.pendN++
		return 1, nil
	}
	for i := 0; i < m.n; i++ {
		prev, err := s.readApprovalLocked(id, i)
		if err != nil {
			return 0, err
		}
		ps, err := wire.UnmarshalSigned(prev.Signed)
		if err != nil {
			return 0, fmt.Errorf("%w: grant %x approval %d: %v", ErrCorrupt, id, i, err)
		}
		if ps.Signer == sa.Signer {
			return 0, ErrExists
		}
	}
	if err := writeAtomic(s.approvalPath(id, m.n), b); err != nil {
		return 0, err
	}
	m.n++
	if g.NotAfter < m.notAfter {
		cur := Grant{ItemID: m.item, RequestID: m.request, Grantee: m.grantee, Group: m.group, GroupRekey: m.rekey, V: m.v, Epoch: m.epoch, Scope: m.scope, NotAfter: g.NotAfter, Created: m.created}
		if err := writeAtomic(filepath.Join(s.grantDir(id), "meta"), encodeGrantMeta(cur)); err != nil {
			return m.n, err
		}
		m.notAfter = g.NotAfter
	}
	return m.n, nil
}

func (s *Store) readApprovalLocked(id [16]byte, i int) (StoredApproval, error) {
	b, err := readFile(s.approvalPath(id, i), maxGrantFile)
	if err != nil {
		return StoredApproval{}, fmt.Errorf("%w: grant %x approval %d: %v", ErrCorrupt, id, i, err)
	}
	d := wire.NewDec(b, maxGrantFile)
	a := StoredApproval{Signed: d.Bytes(maxSmallFile), Envelopes: d.Bytes(maxGrantFile)}
	if err := d.Done(); err != nil {
		return StoredApproval{}, fmt.Errorf("%w: grant %x approval %d: %v", ErrCorrupt, id, i, err)
	}
	return a, nil
}

// MarkComplete records that grant id has the approvals it needs. It is
// written after the approval that completed it.
func (s *Store) MarkComplete(id [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	if !ok {
		return ErrNotFound
	}
	if m.complete {
		return nil
	}
	if err := writeAtomic(filepath.Join(s.grantDir(id), "complete"), []byte{1}); err != nil {
		return err
	}
	m.complete = true
	s.pendN--
	s.indexDone(id, m)
	return nil
}

// DropGrant deletes pending grant id and everything stored with it. A
// complete grant is never deleted (ErrComplete): its releases are what a
// removal's rotation flags are read from (P6-16), so a revoked grant, or
// one of a deleted group or scope, stays.
func (s *Store) DropGrant(id [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	if !ok {
		return ErrNotFound
	}
	if m.complete {
		return ErrComplete
	}
	if err := removeDir(s.grantDir(id)); err != nil {
		return err
	}
	delete(s.grants, id)
	if !m.complete {
		s.pendN--
	}
	return nil
}

func (m *grantMeta) grant(id [16]byte) Grant {
	return Grant{ID: id, ItemID: m.item, RequestID: m.request, Grantee: m.grantee, Group: m.group, GroupRekey: m.rekey, V: m.v, Epoch: m.epoch, Scope: m.scope, NotAfter: m.notAfter,
		Count: m.n, Complete: m.complete, Created: m.created, Uses: m.uses, Revoked: m.revoked, EditUsed: m.editUsed}
}

// PendingFull reports whether the store holds as many pending grants as
// it takes: a new grant's first approval would get ErrFull.
func (s *Store) PendingFull() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendN >= pendingCap
}

// PendingGrants returns the metadata of every grant not complete (no
// approvals; Count set), oldest first.
func (s *Store) PendingGrants() []Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Grant
	for id, m := range s.grants {
		if !m.complete {
			out = append(out, m.grant(id))
		}
	}
	slices.SortFunc(out, func(a, b Grant) int {
		if a.Created != b.Created {
			return int(a.Created - b.Created)
		}
		return bytes.Compare(a.ID[:], b.ID[:])
	})
	return out
}

// EachGrant calls f with the metadata of every stored grant, complete and
// pending, revoked ones included (no approvals; Count set), once each, in
// no set order, until f returns false. It reads the in-memory grant
// index: the list is taken under the store's lock, and f runs without
// it, so f may call the store (Releases).
func (s *Store) EachGrant(f func(Grant) bool) {
	s.mu.Lock()
	all := make([]Grant, 0, len(s.grants))
	for id, m := range s.grants {
		all = append(all, m.grant(id))
	}
	s.mu.Unlock()
	for _, g := range all {
		if !f(g) {
			return
		}
	}
}

// Grant returns a stored grant with its approvals and its state.
func (s *Store) Grant(id [16]byte) (Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	if !ok {
		return Grant{}, ErrNotFound
	}
	g := m.grant(id)
	g.Approvals = make([]StoredApproval, 0, m.n)
	for i := 0; i < m.n; i++ {
		a, err := s.readApprovalLocked(id, i)
		if err != nil {
			return Grant{}, err
		}
		g.Approvals = append(g.Approvals, a)
	}
	return g, nil
}

// ---- requests ----
//
// A request is the file requests/<request id>: its time (Unix seconds),
// the signed request and every reason envelope. The server keeps it so
// that the first approval of a grant can be checked against it and a
// GrantView can show it (P2-10).

func (s *Store) requestPath(id [16]byte) string {
	return filepath.Join(s.dir, "requests", hex.EncodeToString(id[:]))
}

func (s *Store) indexRequests() error {
	ns, err := names(filepath.Join(s.dir, "requests"))
	if err != nil {
		return err
	}
	for _, n := range ns {
		id, err := hex.DecodeString(n)
		if err != nil || len(id) != 16 {
			return fmt.Errorf("%w: unexpected request file %s", ErrCorrupt, n)
		}
		created, signed, _, err := s.readRequest([16]byte(id))
		if err != nil {
			return err
		}
		sr, err := wire.UnmarshalSigned(signed)
		if err != nil {
			return fmt.Errorf("%w: request %x: %v", ErrCorrupt, id, err)
		}
		s.addRequestLocked([16]byte(id), storedRequest{created: created, requester: sr.Signer})
	}
	return nil
}

func (s *Store) addRequestLocked(id [16]byte, r storedRequest) {
	s.reqs[id] = r
	s.reqN[r.requester]++
}

// dropRequestLocked deletes a stored request's file and forgets it.
func (s *Store) dropRequestLocked(id [16]byte) error {
	r, ok := s.reqs[id]
	if !ok {
		return ErrNotFound
	}
	if err := os.Remove(s.requestPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.reqs, id)
	if s.reqN[r.requester]--; s.reqN[r.requester] <= 0 {
		delete(s.reqN, r.requester)
	}
	return nil
}

func (s *Store) readRequest(id [16]byte) (created int64, signed, envelopes []byte, err error) {
	b, err := readFile(s.requestPath(id), maxRequestFile)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("%w: request %x: %v", ErrCorrupt, id, err)
	}
	d := wire.NewDec(b, maxRequestFile)
	created = int64(d.U64())
	signed = d.Bytes(proto.MaxBodyPostRequest)
	envelopes = d.Bytes(items.MaxEnvelopesSize)
	if err := d.Done(); err != nil {
		return 0, nil, nil, fmt.Errorf("%w: request %x: %v", ErrCorrupt, id, err)
	}
	return created, signed, envelopes, nil
}

// PutRequest stores a signed request (a wire.Signed; its signer is the
// requester) and its envelope list (an items.EncodeEnvelopes list) under
// its request id, at created (Unix seconds); added reports a new one. The
// same signed request again is a no-op (added false); another one under a
// stored id is ErrExists. Past MaxRequestsPerMember of its requester's it
// is ErrMemberRequests, past MaxRequests ErrFull.
func (s *Store) PutRequest(id [16]byte, signed, envelopes []byte, created int64) (added bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.reqs[id]; ok {
		_, prev, _, err := s.readRequest(id)
		if err != nil {
			return false, err
		}
		if bytes.Equal(prev, signed) {
			return false, nil
		}
		return false, ErrExists
	}
	sr, err := wire.UnmarshalSigned(signed)
	if err != nil {
		return false, fmt.Errorf("store: request: %w", err)
	}
	if s.reqN[sr.Signer] >= memberReqCap {
		return false, ErrMemberRequests
	}
	if len(s.reqs) >= requestCap {
		return false, ErrFull
	}
	var e wire.Enc
	e.U64(uint64(created))
	e.Bytes(signed)
	e.Bytes(envelopes)
	if len(e.Out()) > maxRequestFile {
		return false, fmt.Errorf("store: request of %d bytes", len(e.Out()))
	}
	if err := writeAtomic(s.requestPath(id), e.Out()); err != nil {
		return false, err
	}
	s.addRequestLocked(id, storedRequest{created: created, requester: sr.Signer})
	return true, nil
}

// DropRequest deletes a stored request (ErrNotFound if there is none).
func (s *Store) DropRequest(id [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropRequestLocked(id)
}

// Request returns a stored request and its envelope list (ErrNotFound if
// there is none).
func (s *Store) Request(id [16]byte) (signed, envelopes []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.reqs[id]; !ok {
		return nil, nil, ErrNotFound
	}
	_, signed, envelopes, err = s.readRequest(id)
	return signed, envelopes, err
}

// PruneRequests deletes the requests stored before before (Unix seconds).
func (s *Store) PruneRequests(before int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for id, r := range s.reqs {
		if r.created >= before {
			continue
		}
		if err := s.dropRequestLocked(id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Revoke marks a grant revoked; no release is recorded for it afterwards.
// changed is false if it was already revoked.
func (s *Store) Revoke(id [16]byte) (changed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	if !ok {
		return false, ErrNotFound
	}
	if m.revoked {
		return false, nil
	}
	if err := writeAtomic(filepath.Join(s.grantDir(id), "revoked"), []byte{1}); err != nil {
		return false, err
	}
	m.revoked = true
	return true, nil
}

// RecordRelease durably records one release of W for a grant, which is
// also its use count (Grant.Uses). It refuses a revoked grant. The caller
// checks the use limit and sends W only after this returns nil.
func (s *Store) RecordRelease(id [16]byte, member [32]byte, v uint64, t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	switch {
	case !ok:
		return ErrNotFound
	case m.revoked:
		return ErrRevoked
	case m.uses == ^uint32(0):
		return ErrFull
	}
	var e wire.Enc
	e.Fixed(member[:])
	e.U64(v)
	e.U64(uint64(t.Unix()))
	if err := writeAtomic(filepath.Join(s.grantDir(id), "r-"+num(uint64(m.uses))), e.Out()); err != nil {
		return err
	}
	m.uses++
	return nil
}

// Releases returns a grant's recorded releases, oldest first.
func (s *Store) Releases(id [16]byte) ([]Release, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	if !ok {
		return nil, ErrNotFound
	}
	out := make([]Release, 0, m.uses)
	for i := uint32(0); i < m.uses; i++ {
		b, err := readFile(filepath.Join(s.grantDir(id), "r-"+num(uint64(i))), 48)
		if err != nil || len(b) != 48 {
			return nil, fmt.Errorf("%w: release %d of grant %x", ErrCorrupt, i, id)
		}
		d := wire.NewDec(b, 48)
		var r Release
		copy(r.Member[:], d.Fixed(32))
		r.V = d.U64()
		r.Time = int64(d.U64())
		out = append(out, r)
	}
	return out, nil
}

// MarkEditUsed records that a use+edit grant's edit was used by an
// accepted upload (single use, N11).
func (s *Store) MarkEditUsed(id [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	if !ok {
		return ErrNotFound
	}
	if m.editUsed {
		return ErrExists
	}
	if err := writeAtomic(filepath.Join(s.grantDir(id), "edit-used"), []byte{1}); err != nil {
		return err
	}
	m.editUsed = true
	return nil
}

// UnmarkEditUsed gives a grant's edit back (MarkEditUsed undone): the
// upload it was marked for was not stored.
func (s *Store) UnmarkEditUsed(id [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[id]
	if !ok {
		return ErrNotFound
	}
	if err := os.Remove(filepath.Join(s.grantDir(id), "edit-used")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	m.editUsed = false
	return nil
}

// ---- mailboxes ----
//
// A mailbox holds at most limit items (the caller's cap) at a time. A
// non-critical item is refused (ErrFull) when the mailbox is full. A
// critical item is never refused: it evicts the oldest non-critical item,
// or, if every held item is critical, goes over the cap (critical items
// are bounded by their triggers). An alert (proto.MailAlert) is the
// exception (F7): at a full mailbox it evicts only an alert from the same
// sender (evictPick: the oldest of the tag with the most held), and is
// refused (ErrFull) when there is none; it never evicts a request, an
// approval or other mail. Ack deletes the member's items below a
// cursor. Sequence numbers only grow: the next one is kept in a "next"
// file when acks empty the mailbox.

func (s *Store) mailDir(m [32]byte) string {
	return filepath.Join(s.dir, "mail", hex.EncodeToString(m[:]))
}

// A mail file is U8 flags ‖ U8 kind ‖ Fixed(32) sender (zero: the
// server) ‖ Bytes(body). Flags is critical (bit 0) | tag << 1; files
// written before tags existed hold 0 or 1 (tag 0).
const mailHeader = 2 + 32

// indexMailbox loads one member's mailbox: the held sequence numbers, each
// item's critical flag and sender (its header) and the next sequence
// number.
func (s *Store) indexMailbox(id []byte, dir string) error {
	ns, err := names(dir)
	if err != nil {
		return err
	}
	mb := &mailbox{}
	for _, n := range ns {
		if n == "next" {
			b, err := readFile(filepath.Join(dir, n), 8)
			if err != nil || len(b) != 8 {
				return fmt.Errorf("%w: mailbox next", ErrCorrupt)
			}
			mb.next = max(mb.next, wire.NewDec(b, 8).U64())
			continue
		}
		seq, ok := parseNum(n)
		if !ok {
			return fmt.Errorf("%w: unexpected mail file %s", ErrCorrupt, n)
		}
		h, err := mailHead(filepath.Join(dir, n))
		if err != nil {
			return err
		}
		mb.add(mailEntry{seq: seq, crit: h[0]&1 == 1, kind: h[1], tag: h[0] >> 1, from: [32]byte(h[2:])})
		mb.next = max(mb.next, seq+1)
	}
	slices.SortFunc(mb.entries, func(a, b mailEntry) int {
		switch {
		case a.seq < b.seq:
			return -1
		case a.seq > b.seq:
			return 1
		}
		return 0
	})
	s.mail[[32]byte(id)] = mb
	return nil
}

func mailHead(p string) ([]byte, error) {
	f, err := fsx.OpenRegular(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, mailHeader)
	if _, err := io.ReadFull(f, b); err != nil {
		return nil, fmt.Errorf("%w: mail file %s", ErrCorrupt, p)
	}
	return b, nil
}

func (s *Store) box(m [32]byte) *mailbox {
	mb := s.mail[m]
	if mb == nil {
		mb = &mailbox{}
		s.mail[m] = mb
	}
	return mb
}

// Deliver adds an item from the server to member's mailbox and returns
// its sequence number, under the rule above (limit 0: no cap).
func (s *Store) Deliver(member [32]byte, kind uint8, body []byte, limit uint64, critical bool) (uint64, error) {
	return s.DeliverFrom(member, [32]byte{}, kind, body, limit, critical)
}

// HeldFrom is the number of items member's mailbox holds from sender.
func (s *Store) HeldFrom(member, sender [32]byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb := s.mail[member]; mb != nil {
		return mb.from[sender]
	}
	return 0
}

// DeliverFrom is Deliver for an item sent by a member, or an alert sent
// by the server's node key (counted by HeldFrom).
func (s *Store) DeliverFrom(member, sender [32]byte, kind uint8, body []byte, limit uint64, critical bool) (uint64, error) {
	seq, _, err := s.DeliverTagged(member, sender, kind, 0, body, limit, critical)
	return seq, err
}

// MaxMailTag is the largest tag DeliverTagged takes.
const MaxMailTag = 127

// DeliverTagged is DeliverFrom with a tag (at most MaxMailTag): the
// sender's class of the item, which evictPick balances (an alert's rule).
//
// The file is written and synced outside s.mu (T8-12): under s.mu the
// item's place is reserved (its sequence number, a pending entry that
// counts toward the caps, so they stay exact under concurrent deliveries)
// and any item it evicts is taken out of the index; the write runs
// unlocked; then the entry is marked written under s.mu. So no other
// store call waits on a mail's fsync. A pending item is not served
// (Mailbox stops before it, keeping the order), not evicted and not acked
// past (Ack stops at it); one taken out meanwhile (DropFrom) has its file
// removed once written.
//
// An evicted item's file is removed only once the new item is written,
// after s.mu is released: a crash in between leaves it held at the next
// Open (one over the cap until the next delivery evicts). If the write
// fails, the evicted items go back in the index (S1), unless acked
// meanwhile: the failed item's place is theirs again, so the cap holds,
// and nothing is lost for the item not delivered. A write whose rename
// happened but whose directory sync then failed (S2) has its file
// removed, so it does not come back at the next Open as an item the
// caller was told failed.
//
// evicted is how many held items the delivery took the place of (0 on
// an error): the caller counts them as dropped.
func (s *Store) DeliverTagged(member, sender [32]byte, kind, tag uint8, body []byte, limit uint64, critical bool) (seq uint64, evicted int, err error) {
	if tag > MaxMailTag {
		return 0, 0, fmt.Errorf("store: mail tag %d", tag)
	}
	var e wire.Enc
	flags := tag << 1
	if critical {
		flags |= 1
	}
	e.U8(flags)
	e.U8(kind)
	e.Fixed(sender[:])
	e.Bytes(body)

	s.mu.Lock()
	mb := s.box(member)
	gen := mb.dropGen
	var out []mailEntry
	if limit > 0 && uint64(len(mb.entries)) >= limit {
		var i int
		switch {
		case kind == proto.MailAlert:
			i = evictPick(mb, sender, kind)
		case critical:
			i = slices.IndexFunc(mb.entries, func(e mailEntry) bool { return !e.crit && !e.pending })
		default:
			i = -2
		}
		if i == -2 || (i < 0 && kind == proto.MailAlert) {
			s.mu.Unlock()
			return 0, 0, ErrFull
		}
		if i >= 0 {
			out = append(out, mb.entries[i])
			s.unindexLocked(mb, i)
		}
	}
	seq = mb.next
	mb.next++
	mb.add(mailEntry{seq: seq, crit: critical, kind: kind, tag: tag, from: sender, pending: true})
	s.mu.Unlock()

	path := s.mailPath(member, seq)
	renamed, err := writeAtomicR(path, e.Out())
	if err != nil && renamed {
		// S2: not held, so not to come back at Open; the removal made
		// durable as best it can be (review m5).
		if os.Remove(path) == nil {
			_ = mailDirSync(filepath.Dir(path))
		}
	}

	s.mu.Lock()
	i, held := slices.BinarySearchFunc(mb.entries, seq, func(e mailEntry, seq uint64) int { return cmp.Compare(e.seq, seq) })
	switch {
	case held && err != nil:
		s.unindexLocked(mb, i)
	case held:
		mb.entries[i].pending = false
	}
	var gone []uint64 // evicted files to remove
	for _, o := range out {
		if err == nil || o.seq < mb.acked || mb.dropped[dropKey{o.from, o.kind}] > gen {
			gone = append(gone, o.seq)
			continue
		}
		j, _ := slices.BinarySearchFunc(mb.entries, o.seq, func(e mailEntry, seq uint64) int { return cmp.Compare(e.seq, seq) })
		mb.entries = slices.Insert(mb.entries, j, o)
		mb.add0(o)
	}
	s.mu.Unlock()
	s.removeMails(member, gone)
	if err != nil {
		return 0, 0, err
	}
	if !held { // dropped while written
		s.removeMails(member, []uint64{seq})
	}
	return seq, len(out), nil
}

// evictPick is the index of the item of kind from sender to evict first:
// the oldest of the tag that has the most such items held (ties: the tag
// whose oldest is older), so a class that floods evicts its own items
// first; -1 for none.
func evictPick(mb *mailbox, sender [32]byte, kind uint8) int {
	var count [MaxMailTag + 1]int
	first := [MaxMailTag + 1]int{}
	for i := range first {
		first[i] = -1
	}
	best := -1
	for i, e := range mb.entries {
		if e.kind != kind || e.from != sender || e.pending {
			continue
		}
		t := e.tag
		if first[t] < 0 {
			first[t] = i
		}
		count[t]++
		if best < 0 || count[t] > count[best] || count[t] == count[best] && first[t] < first[best] {
			best = int(t)
		}
	}
	if best < 0 {
		return -1
	}
	return first[best]
}

// EvictOldestFrom deletes one item of kind that member's mailbox holds
// from sender (evictPick: the oldest of the tag with the most held), and
// reports whether there was one: the server makes room for a new alert
// at its MaxHeldAlerts (never a request or an approval, which come from
// members).
//
// The item leaves the index under s.mu; its file is removed after (as
// DeliverTagged's evictions).
func (s *Store) EvictOldestFrom(member, sender [32]byte, kind uint8) (bool, error) {
	s.mu.Lock()
	mb := s.mail[member]
	if mb == nil {
		s.mu.Unlock()
		return false, nil
	}
	i := evictPick(mb, sender, kind)
	if i < 0 {
		s.mu.Unlock()
		return false, nil
	}
	seq := s.unindexLocked(mb, i)
	s.mu.Unlock()
	return true, s.removeMails(member, []uint64{seq})
}

// DropFrom deletes every item of kind that member's mailbox holds from
// sender (a demoted admin's waiting alerts) and returns how many.
func (s *Store) DropFrom(member, sender [32]byte, kind uint8) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mb := s.mail[member]
	if mb == nil {
		return 0, nil
	}
	mb.dropGen++
	if mb.dropped == nil {
		mb.dropped = make(map[dropKey]uint64)
	}
	mb.dropped[dropKey{sender, kind}] = mb.dropGen
	n := 0
	for i := 0; i < len(mb.entries); {
		if e := mb.entries[i]; e.kind != kind || e.from != sender {
			i++
			continue
		}
		if err := s.evictLocked(member, mb, i); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// unindexLocked takes member's held item i out of the index and returns
// its sequence number, for removeMails once s.mu is released. s.mu held.
func (s *Store) unindexLocked(mb *mailbox, i int) uint64 {
	seq := mb.entries[i].seq
	mb.forget(mb.entries[i])
	mb.entries = slices.Delete(mb.entries, i, i+1)
	return seq
}

// removeMails removes member's mail files seqs (taken out of the index),
// returning the first error. Call without s.mu.
func (s *Store) removeMails(member [32]byte, seqs []uint64) error {
	var first error
	for _, seq := range seqs {
		if err := s.removeMail(member, seq); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// evictLocked deletes member's held item i. s.mu held.
func (s *Store) evictLocked(member [32]byte, mb *mailbox, i int) error {
	if err := s.removeMail(member, mb.entries[i].seq); err != nil {
		return err
	}
	mb.forget(mb.entries[i])
	mb.entries = slices.Delete(mb.entries, i, i+1)
	return nil
}

func (s *Store) removeMail(member [32]byte, seq uint64) error {
	err := os.Remove(s.mailPath(member, seq))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Ack deletes member's items with a sequence number below upTo (at most
// MailNext), stopping at the first item still being written (pending,
// S3): an ack never discards an item Mailbox has not served yet. The next
// sequence number is kept first, so it never goes back even if a crash
// interrupts the deletions.
func (s *Store) Ack(member [32]byte, upTo uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	mb := s.box(member)
	if upTo > mb.next {
		return fmt.Errorf("%w: ack past the last item", ErrNotFound)
	}
	var e wire.Enc
	e.U64(mb.next)
	if err := writeAtomic(filepath.Join(s.mailDir(member), "next"), e.Out()); err != nil {
		return err
	}
	n := 0
	stop := upTo
	if i := slices.IndexFunc(mb.entries, func(e mailEntry) bool { return e.pending }); i >= 0 {
		stop = min(stop, mb.entries[i].seq)
	}
	mb.acked = max(mb.acked, stop)
	for n < len(mb.entries) && mb.entries[n].seq < stop {
		if err := s.removeMail(member, mb.entries[n].seq); err != nil {
			mb.entries = mb.entries[n:]
			return err
		}
		mb.forget(mb.entries[n])
		n++
	}
	mb.entries = mb.entries[n:]
	return fsx.SyncDir(s.mailDir(member))
}

// MailNext is the sequence number the next item of member's mailbox gets,
// or, while an item is being written (pending), that item's: Mailbox
// serves nothing from there on until it is written.
func (s *Store) MailNext(member [32]byte) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb := s.mail[member]; mb != nil {
		if i := slices.IndexFunc(mb.entries, func(e mailEntry) bool { return e.pending }); i >= 0 {
			return mb.entries[i].seq
		}
		return mb.next
	}
	return 0
}

// MailCount is the number of items member's mailbox holds.
func (s *Store) MailCount(member [32]byte) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb := s.mail[member]; mb != nil {
		return uint64(len(mb.entries))
	}
	return 0
}

// Mailbox returns member's held items from cursor on: at most max items
// and, past the first, at most maxBytes of bodies.
func (s *Store) Mailbox(member [32]byte, cursor uint64, max int, maxBytes int) ([]Mail, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mb := s.mail[member]
	if mb == nil {
		return nil, nil
	}
	var out []Mail
	total := 0
	for _, ent := range mb.entries {
		if ent.seq < cursor {
			continue
		}
		if ent.pending {
			break // later items wait for it: the order holds
		}
		if len(out) >= max {
			break
		}
		b, err := readFile(s.mailPath(member, ent.seq), maxSmallFile)
		if err != nil {
			return nil, fmt.Errorf("%w: mail %d: %v", ErrCorrupt, ent.seq, err)
		}
		d := wire.NewDec(b, maxSmallFile)
		d.U8() // critical flag
		kind := d.U8()
		d.Fixed(32) // sender
		m := Mail{Seq: ent.seq, Kind: kind, Body: d.Bytes(maxSmallFile)}
		if err := d.Done(); err != nil {
			return nil, fmt.Errorf("%w: mail %d: %v", ErrCorrupt, ent.seq, err)
		}
		if len(out) > 0 && total+len(m.Body) > maxBytes {
			break
		}
		total += len(m.Body)
		out = append(out, m)
	}
	return out, nil
}

// ---- invites ----

// maxInviteFile caps an invite file: the header, the signed approval and
// the sealed knock key.
const maxInviteFile = 160 + 4 + 1024 + 4 + 64

func decodeInvite(b []byte) (invite, error) {
	d := wire.NewDec(b, maxInviteFile)
	var iv invite
	if d.U8() != 3 {
		return iv, errors.New("unknown invite format")
	}
	iv.notAfter = int64(d.U64())
	used := d.U8()
	iv.usedAt = int64(d.U64())
	copy(iv.joiner[:], d.Fixed(32))
	iv.admittedAt = int64(d.U64())
	copy(iv.inviter[:], d.Fixed(32))
	copy(iv.knockID[:], d.Fixed(32))
	iv.approval = d.Bytes(1024)
	iv.knock = d.Bytes(64)
	if err := d.Done(); err != nil {
		return iv, err
	}
	if used > 1 {
		return iv, errors.New("bad used flag")
	}
	iv.used = used == 1
	return iv, nil
}

func inviteAAD(h [32]byte) []byte {
	return append([]byte("coffer-server/invite-knock/"), h[:]...)
}

func (s *Store) putInvite(h [32]byte, iv invite) error {
	var e wire.Enc
	e.U8(3)
	e.U64(uint64(iv.notAfter))
	if iv.used {
		e.U8(1)
	} else {
		e.U8(0)
	}
	e.U64(uint64(iv.usedAt))
	e.Fixed(iv.joiner[:])
	e.U64(uint64(iv.admittedAt))
	e.Fixed(iv.inviter[:])
	e.Fixed(iv.knockID[:])
	e.Bytes(iv.approval)
	e.Bytes(iv.knock)
	if err := writeAtomic(filepath.Join(s.dir, "invites", hex.EncodeToString(h[:])), e.Out()); err != nil {
		return err
	}
	s.inv[h] = iv
	return nil
}

// delInvite removes an invite, its sealed knock key with it. Call with
// s.mu held.
func (s *Store) delInvite(h [32]byte) error {
	if err := os.Remove(filepath.Join(s.dir, "invites", hex.EncodeToString(h[:]))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.inv, h)
	return nil
}

// PutInvite registers an invite token hash, valid until notAfter, with
// the inviting admin's key id and signed approval, and the invite's knock
// key (kept sealed under the storage key) and its id (knock.KeyID: the
// listener reports it for each connection).
func (s *Store) PutInvite(h [32]byte, notAfter int64, inviter [32]byte, approval, knock []byte, knockID [32]byte) error {
	if len(approval) > 1024 || len(knock) == 0 || len(knock) > 32 {
		return errors.New("store: invite approval or knock key out of range")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.inv[h]; ok {
		return ErrExists
	}
	sealed, err := s.seal(knock, inviteAAD(h))
	if err != nil {
		return err
	}
	return s.putInvite(h, invite{notAfter: notAfter, inviter: inviter, knockID: knockID, approval: bytes.Clone(approval), knock: sealed})
}

// InviteValid reports whether an invite is unused and unexpired at now,
// without using it (ErrNotFound / ErrExpired as UseInvite).
func (s *Store) InviteValid(h [32]byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	iv, ok := s.inv[h]
	switch {
	case !ok || iv.used:
		return ErrNotFound
	case now.Unix() >= iv.notAfter:
		return ErrExpired
	}
	return nil
}

// InviteRecord describes a stored invite.
type InviteRecord struct {
	Hash       [32]byte // the token hash it is registered under
	Inviter    [32]byte
	Approval   []byte
	Used       bool
	UsedAt     int64
	Joiner     [32]byte
	AdmittedAt int64
}

// Invite returns the invite registered under h (ErrNotFound).
func (s *Store) Invite(h [32]byte) (InviteRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	iv, ok := s.inv[h]
	if !ok {
		return InviteRecord{}, ErrNotFound
	}
	return iv.record(h), nil
}

func (iv invite) record(h [32]byte) InviteRecord {
	return InviteRecord{Hash: h, Inviter: iv.inviter, Approval: bytes.Clone(iv.approval), Used: iv.used, UsedAt: iv.usedAt, Joiner: iv.joiner, AdmittedAt: iv.admittedAt}
}

// InviteApproval returns an invite's signed approval.
func (s *Store) InviteApproval(h [32]byte) ([]byte, error) {
	r, err := s.Invite(h)
	return r.Approval, err
}

// InviteOf returns the used invite whose newcomer is joiner (ErrNotFound).
// If joiner used more than one, the choice is deterministic: one not yet
// admitted first, then the newest use, then the lowest token hash.
func (s *Store) InviteOf(joiner [32]byte) (InviteRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best [32]byte
	found := false
	better := func(h [32]byte, a, b invite) bool {
		if (a.admittedAt == 0) != (b.admittedAt == 0) {
			return a.admittedAt == 0
		}
		if a.usedAt != b.usedAt {
			return a.usedAt > b.usedAt
		}
		return bytes.Compare(h[:], best[:]) < 0
	}
	for h, iv := range s.inv {
		if iv.used && iv.joiner == joiner && (!found || better(h, iv, s.inv[best])) {
			best, found = h, true
		}
	}
	if !found {
		return InviteRecord{}, ErrNotFound
	}
	return s.inv[best].record(best), nil
}

// UseInvite burns an unused, unexpired invite for the newcomer joiner
// (ErrNotFound for an unknown or used one, ErrExpired after its time).
func (s *Store) UseInvite(h [32]byte, now time.Time, joiner [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	iv, ok := s.inv[h]
	switch {
	case !ok || iv.used:
		return ErrNotFound
	case now.Unix() >= iv.notAfter:
		return ErrExpired
	}
	iv.used, iv.usedAt, iv.joiner = true, now.Unix(), joiner
	return s.putInvite(h, iv)
}

// UnuseInvite undoes UseInvite (the join request reached no admin).
func (s *Store) UnuseInvite(h [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	iv, ok := s.inv[h]
	if !ok || !iv.used || iv.admittedAt != 0 {
		return ErrNotFound
	}
	iv.used, iv.usedAt, iv.joiner = false, 0, [32]byte{}
	return s.putInvite(h, iv)
}

// InviteAdmitted records that joiner was admitted at now: its invite's
// knock key is then live only until the member has the team's key
// (RetireInviteOf), for at most InviteKeyLife.AfterAdmit. It reports
// whether an invite changed.
func (s *Store) InviteAdmitted(joiner [32]byte, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for h, iv := range s.inv {
		if iv.used && iv.joiner == joiner && iv.admittedAt == 0 {
			iv.admittedAt = now.Unix()
			if err := s.putInvite(h, iv); err != nil {
				return changed, err
			}
			changed = true
		}
	}
	return changed, nil
}

// RetireInviteOf deletes the invite (and its knock key) of the admitted
// member joiner once it reached the server with another knock key
// (knockID: the session's), so it holds the team's. It reports whether
// one was deleted.
func (s *Store) RetireInviteOf(joiner, knockID [32]byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	done := false
	for h, iv := range s.inv {
		if iv.used && iv.joiner == joiner && iv.admittedAt != 0 && iv.knockID != knockID {
			if err := s.delInvite(h); err != nil {
				return done, err
			}
			done = true
		}
	}
	return done, nil
}

// CancelInvite deletes the invite registered under h, with its knock key
// (ErrNotFound).
func (s *Store) CancelInvite(h [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.inv[h]; !ok {
		return ErrNotFound
	}
	return s.delInvite(h)
}

// InviteKeyLife says how long a used invite's knock key opens the port:
// from the join request until the admission (BeforeAdmit), then from the
// admission until the member has the team's key (at most AfterAdmit).
type InviteKeyLife struct {
	BeforeAdmit, AfterAdmit time.Duration
	// KeepExpired keeps an unused invite's record (its key dead) this
	// long past its expiry, so a late join is told "expired".
	KeepExpired time.Duration
}

// inviteKnockLive reports whether an invite's knock key opens the port at
// now: while the invite is unused and unexpired; once used, until
// BeforeAdmit after the join request; once admitted, until AfterAdmit
// after the admission (RetireInviteOf ends it sooner).
func inviteKnockLive(iv invite, now time.Time, life InviteKeyLife) bool {
	switch {
	case !iv.used:
		return now.Unix() < iv.notAfter
	case iv.admittedAt == 0:
		return now.Before(time.Unix(iv.usedAt, 0).Add(life.BeforeAdmit))
	}
	return now.Before(time.Unix(iv.admittedAt, 0).Add(life.AfterAdmit))
}

// InviteKnockKeys returns the knock keys of the invites live at now (see
// inviteKnockLive), decrypted (the caller owns and wipes them).
func (s *Store) InviteKnockKeys(now time.Time, life InviteKeyLife) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][]byte
	for h, iv := range s.inv {
		if !inviteKnockLive(iv, now, life) {
			continue
		}
		k, err := s.open(iv.knock, inviteAAD(h))
		if err != nil {
			for _, x := range out {
				secmem.Wipe(x)
			}
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// LiveInviteKnocks counts the invites whose knock key is live at now.
func (s *Store) LiveInviteKnocks(now time.Time, life InviteKeyLife) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, iv := range s.inv {
		if inviteKnockLive(iv, now, life) {
			n++
		}
	}
	return n
}

// PruneInvites deletes the invites whose knock key has ended at now: an
// unused one KeepExpired past its expiry, a used one not admitted within BeforeAdmit,
// an admitted one past AfterAdmit (their sealed knock keys go with them).
func (s *Store) PruneInvites(now time.Time, life InviteKeyLife) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, iv := range s.inv {
		if inviteKnockLive(iv, now, life) || !iv.used && now.Before(time.Unix(iv.notAfter, 0).Add(life.KeepExpired)) {
			continue
		}
		if err := s.delInvite(h); err != nil {
			return err
		}
	}
	return nil
}

// LiveInviteKnocksBy counts inviter's invites whose knock key is live at
// now: open, used and waiting for the admission, or admitted and waiting
// for the member's first team-key session.
func (s *Store) LiveInviteKnocksBy(inviter [32]byte, now time.Time, life InviteKeyLife) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, iv := range s.inv {
		if iv.inviter == inviter && inviteKnockLive(iv, now, life) {
			n++
		}
	}
	return n
}

// OpenInvites counts the unused invites valid at now.
func (s *Store) OpenInvites(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, iv := range s.inv {
		if !iv.used && now.Unix() < iv.notAfter {
			n++
		}
	}
	return n
}

// HasInvites reports whether an unused invite is valid at now.
func (s *Store) HasInvites(now time.Time) bool { return s.OpenInvites(now) > 0 }

// InvitesUntil is the latest expiry of the unused invites (zero if none).
func (s *Store) InvitesUntil() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	var max int64
	for _, iv := range s.inv {
		if !iv.used && iv.notAfter > max {
			max = iv.notAfter
		}
	}
	if max == 0 {
		return time.Time{}
	}
	return time.Unix(max, 0)
}

// ---- audit ----

// AppendAudit stores a member's signed audit event; with limitBytes > 0 an
// event that would take the member's stored audit bytes past limitBytes
// gets ErrFull.
func (s *Store) AppendAudit(member [32]byte, event []byte, limitBytes uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq := s.audit[member]
	if limitBytes > 0 && s.auditB[member]+uint64(len(event)) > limitBytes {
		return ErrFull
	}
	p := filepath.Join(s.dir, "audit", hex.EncodeToString(member[:]), num(seq))
	if err := writeAtomic(p, event); err != nil {
		return err
	}
	s.audit[member] = seq + 1
	s.auditB[member] += uint64(len(event))
	return nil
}

// AuditFits reports whether an event of n bytes fits member's audit quota
// of limitBytes (0: no cap), as AppendAudit checks it.
func (s *Store) AuditFits(member [32]byte, n int, limitBytes uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return limitBytes == 0 || s.auditB[member]+uint64(n) <= limitBytes
}

// ---- knock keys and bootstrap ----

// PutKnockKeys replaces the stored knock keys (encrypted under the storage
// key).
func (s *Store) PutKnockKeys(keys []KnockKey) error {
	var e wire.Enc
	e.U32(uint32(len(keys)))
	for _, k := range keys {
		e.Bytes(k.Key)
		e.U64(uint64(k.Created))
		e.U64(k.LogSize)
	}
	plain := e.Out()
	defer secmem.Wipe(plain)
	s.mu.Lock()
	defer s.mu.Unlock()
	sealed, err := s.seal(plain, knockAAD)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.dir, "knock"), sealed)
}

// KnockKeys returns the stored knock keys (none: ErrNotFound).
func (s *Store) KnockKeys() ([]KnockKey, error) {
	b, err := readFile(filepath.Join(s.dir, "knock"), maxSmallFile)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	plain, err := s.open(b, knockAAD)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(plain)
	d := wire.NewDec(plain, maxSmallFile)
	n := d.U32()
	if n > 64 {
		return nil, fmt.Errorf("%w: knock keys: %v", ErrCorrupt, wire.ErrTooLong)
	}
	var out []KnockKey
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		out = append(out, KnockKey{Key: d.Bytes(64), Created: int64(d.U64()), LogSize: d.U64()})
	}
	if err := d.Done(); err != nil {
		return nil, fmt.Errorf("%w: knock keys: %v", ErrCorrupt, err)
	}
	return out, nil
}

// ReadKnockKeys reads the knock keys of the store in dir without taking
// its lock, so it works while a server runs there (coffer-server
// witness-code). Every write is an atomic rename, so it reads either the
// old or the new set, never a mix.
func ReadKnockKeys(dir string, storageKey []byte) ([]KnockKey, error) {
	s := &Store{dir: dir}
	if err := s.SetStorageKey(storageKey); err != nil {
		return nil, err
	}
	defer secmem.Wipe(s.key)
	return s.KnockKeys()
}

// ReadGenesis reads log entry 0 of the store in dir without taking its
// lock (coffer-server witness-code, while a server runs). ErrNotFound
// before genesis.
func ReadGenesis(dir string) (teamlog.Entry, error) {
	s := &Store{dir: dir}
	b, err := readFile(s.logPath(0), proto.MaxFrame)
	if err != nil {
		return teamlog.Entry{}, err
	}
	e, err := teamlog.UnmarshalEntry(b)
	if err != nil {
		return teamlog.Entry{}, fmt.Errorf("%w: genesis: %v", ErrCorrupt, err)
	}
	return e, nil
}

// SetRotateDue records that the knock key must rotate at t, keeping an
// earlier recorded time. It survives a restart until ClearRotateDue.
func (s *Store) SetRotateDue(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.rotateDue(); ok && !t.Before(cur) {
		return nil
	}
	var e wire.Enc
	e.U64(uint64(t.Unix()))
	return writeAtomic(filepath.Join(s.dir, "rotate-due"), e.Out())
}

// RotateDue is the recorded rotation time, if any.
func (s *Store) RotateDue() (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotateDue()
}

func (s *Store) rotateDue() (time.Time, bool) {
	b, err := readFile(filepath.Join(s.dir, "rotate-due"), 8)
	if err != nil || len(b) != 8 {
		// Unreadable counts as due now: an extra rotation is harmless.
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrNotFound) {
			return time.Time{}, false
		}
		return time.Unix(0, 0), true
	}
	return time.Unix(int64(wire.NewDec(b, 8).U64()), 0), true
}

// ClearRotateDue removes the recorded rotation time (after a rotation).
func (s *Store) ClearRotateDue() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(filepath.Join(s.dir, "rotate-due"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fsx.SyncDir(s.dir)
}

// ---- outbox ----
//
// The outbox holds notices the server owes members (knock keys, revoked
// and approval notices) whose delivery failed, so a restart does not lose
// them. One file per (member, kind, tag): queueing the same triple again
// replaces the body. A member holds at most MaxOutbox.

func (s *Store) outPath(k outKey) string {
	return filepath.Join(s.dir, "outbox", hex.EncodeToString(k.member[:]),
		fmt.Sprintf("%02x-%s", k.kind, hex.EncodeToString(k.tag[:])))
}

func parseOutName(n string) (outKey, bool) {
	var k outKey
	if len(n) != 2+1+32 || n[2] != '-' {
		return k, false
	}
	kb, err1 := hex.DecodeString(n[:2])
	tb, err2 := hex.DecodeString(n[3:])
	if err1 != nil || err2 != nil {
		return k, false
	}
	k.kind, k.tag = kb[0], [16]byte(tb)
	return k, true
}

// QueueOut queues a notice (ErrFull past MaxOutbox for a new one).
func (s *Store) QueueOut(member [32]byte, kind uint8, tag [16]byte, body []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := outKey{member, kind, tag}
	if !s.out[k] && s.outN[member] >= MaxOutbox {
		return ErrFull
	}
	if err := writeAtomic(s.outPath(k), body); err != nil {
		return err
	}
	if !s.out[k] {
		s.out[k] = true
		s.outN[member]++
	}
	return nil
}

// Outbox returns the queued notices it can read. An entry whose file
// cannot be read (deleted from outside, a permissions problem, a disk
// error) is skipped, not fatal: the others are still returned, and err
// (ErrCorrupt) names the skipped ones, so one bad file never holds back
// the rest (final review I-3). A skipped entry stays queued: it is read
// again next time.
func (s *Store) Outbox() ([]Out, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Out, 0, len(s.out))
	var bad []error
	for k := range s.out {
		b, err := readFile(s.outPath(k), maxSmallFile)
		if err != nil {
			bad = append(bad, fmt.Errorf("%x kind %d tag %x: %v", k.member[:8], k.kind, k.tag[:], err))
			continue
		}
		out = append(out, Out{Member: k.member, Kind: k.kind, Tag: k.tag, Body: b})
	}
	if len(bad) > 0 {
		return out, fmt.Errorf("%w: outbox: %d unreadable: %w", ErrCorrupt, len(bad), errors.Join(bad...))
	}
	return out, nil
}

// DropOut removes a queued notice (none: no error).
func (s *Store) DropOut(member [32]byte, kind uint8, tag [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := outKey{member, kind, tag}
	if !s.out[k] {
		return nil
	}
	if err := os.Remove(s.outPath(k)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.out, k)
	if s.outN[member]--; s.outN[member] <= 0 {
		delete(s.outN, member)
	}
	return nil
}

// PutBootstrap stores the SHA-256 of the bootstrap token.
func (s *Store) PutBootstrap(h [32]byte) error {
	return writeAtomic(filepath.Join(s.dir, "bootstrap"), h[:])
}

// Bootstrap returns the bootstrap token hash (ErrNotFound once cleared).
func (s *Store) Bootstrap() ([32]byte, error) {
	b, err := readFile(filepath.Join(s.dir, "bootstrap"), 32)
	if err != nil {
		return [32]byte{}, err
	}
	if len(b) != 32 {
		return [32]byte{}, ErrCorrupt
	}
	return [32]byte(b), nil
}

// ClearBootstrap removes the bootstrap token hash (after genesis).
func (s *Store) ClearBootstrap() error {
	err := os.Remove(filepath.Join(s.dir, "bootstrap"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return fsx.SyncDir(s.dir)
}
