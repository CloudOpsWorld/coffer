// Package client is the member side of team sharing (spec §6.4, §9, §12):
// it keeps the team state it verified itself from the co-signed log, talks
// to the team server, and holds the member's team secrets in memory (Keys,
// Cache) where a lock wipes them at once.
//
// Trust: nothing the server says is believed without a check. Every log
// entry is applied with teamlog.Apply; the handover heads are walked with
// CheckHandoverHead and the newest head checked with CheckHead (fresh,
// witness quorum; R17, R18, R20); the Merkle root of the entries this
// client received must equal each head's root (N2: leaves come from the
// entry bytes the server returned, sizes and roots only from co-signed
// heads); a head never goes back past the last one accepted, persisted as
// an Anchor across restarts. Every grant is checked with items.ValidGrant
// before it is kept and before each use, and every version with
// items.VerifyStored against the author's key from the log's key history,
// removed authors included (R24). VerifyStored proves who wrote a version,
// not that the server accepted it under the rules of the time (N12).
//
// Locking: Client methods never hold a mutex across network I/O. Wipe
// (called by the agent's lock) zeroes the keys and the cached parts at
// once, CPU only, and cancels every call in flight: its connection is
// closed and the call returns ErrLocked.
//
// Network: the client only dials (transport.Dial: literal IP:port, knock,
// TLS 1.3 with the server's key pinned). It never listens.
package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/chain"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
)

const (
	// RequestTimeout bounds each request and its response (N9).
	RequestTimeout = 30 * time.Second
	// maxRetries bounds the rebuilds after a retryable refusal (N10).
	maxRetries = 3
	// maxLogRounds bounds the log fetches of one Sync.
	maxLogRounds = 1 << 16
)

// errTransient marks a connection failure (not a refusal, not a bad
// answer): what it interrupted is tried again later.
var errTransient = errors.New("team: connection failed")

// Errors. Server refusals wrap the sentinel matching their code.
var (
	ErrLocked       = errors.New("locked")
	ErrHead         = errors.New("team: the server's log head was not accepted")
	ErrNoHead       = errors.New("team: no co-signed head yet (sync first, or the witnesses have not signed one)")
	ErrNotFound     = errors.New("team: not found")
	ErrNoGrant      = errors.New("team: no valid grant for this item")
	ErrExpired      = errors.New("team: expired")
	ErrRevoked      = errors.New("team: grant revoked")
	ErrExhausted    = errors.New("team: no uses left on this grant")
	ErrConflict     = errors.New("team: the item changed meanwhile; retry")
	ErrSelfApproval = errors.New("team: an admin may not approve their own access")
	ErrSameAdmin    = errors.New("team: the proposer cannot co-sign its own change; a second admin must")
	ErrStale        = errors.New("team: the team log moved; propose the change again")
	ErrNotAdmin     = errors.New("team: not an admin for this")
	ErrRefused      = errors.New("team: refused")
	ErrNotMember    = errors.New("team: not a member of the item's scope")
	// ErrTLSRefused: the server refused this member's key at TLS (a
	// removed member), or its key is not the pinned one.
	ErrTLSRefused = errors.New("team: the server refused the connection at TLS (removed from the team, or not the team's server)")
	// ErrUnreachable: the server sent nothing (N8: often a clock off by
	// more than 90 seconds; transport.ErrNotCoffer says so).
	ErrUnreachable = errors.New("team: the server did not answer")
	// ErrNewVersion: the item has a newer version than every grant this
	// member holds for it covers (a grant covers one version, spec §6.4).
	// It wraps ErrNoGrant.
	ErrNewVersion = fmt.Errorf("%w: the item has a newer version", ErrNoGrant)
	// ErrStuck, ErrPending and ErrEpochChanged are the items errors of
	// the same name, so a local check and a server refusal
	// (CodeStuck, CodePendingGrant, CodeEpochChanged) match alike.
	ErrStuck        = items.ErrStuck
	ErrPending      = items.ErrPending
	ErrEpochChanged = items.ErrEpochChanged
	// ErrMismatch: an approval that joins a pending grant does not agree
	// with it (its uses or rights differ). It is the items error.
	ErrMismatch = items.ErrMismatch
	// ErrSharesCorrupt: the shares of a grant combine into a wrong a_v
	// (P2-17). It is the items error; Use wraps it with the share epoch and
	// the senders the server froze for it.
	ErrSharesCorrupt = items.ErrSharesCorrupt
	// ErrDuplicateApprover: this admin has approved the pending grant
	// already. It is the items error.
	ErrDuplicateApprover = items.ErrDuplicateApprover
	// ErrGroupKeyPending: the group's key at its current re-key count is
	// not complete yet (CodeGroupKeyPending, P3-10): its members' agents
	// make it in the background (GroupJobs). Not retryable at once.
	ErrGroupKeyPending = errors.New("team: the group's key is not complete yet (its members' agents make it in the background); try again later")
	// ErrGroupChanged: the group re-keyed or changed meanwhile
	// (CodeGroupChanged, retryable): sync and approve again.
	ErrGroupChanged = errors.New("team: the group changed meanwhile (a member was removed and it re-keys); sync and try again")
)

// serverErr maps a server refusal to the client's errors.
func serverErr(e *proto.Error) error {
	var s error = ErrRefused
	switch e.Code {
	case proto.CodeNotFound:
		s = ErrNotFound
	case proto.CodeConflict, proto.CodeAdminSetChanged:
		s = ErrConflict
	case proto.CodeNoGrant:
		s = ErrNoGrant
	case proto.CodeExpired:
		s = ErrExpired
	case proto.CodeRevoked:
		s = ErrRevoked
	case proto.CodeExhausted:
		s = ErrExhausted
	case proto.CodeSelfApproval:
		s = ErrSelfApproval
	case proto.CodeSameSigner:
		s = ErrSameAdmin
	case proto.CodeEntryStale:
		s = ErrStale
	case proto.CodeNotAdmin:
		s = ErrNotAdmin
	case proto.CodeNotMember:
		s = ErrNotMember
	case proto.CodeSuperseded:
		s = ErrNewVersion
	case proto.CodeStuck:
		s = ErrStuck
	case proto.CodePendingGrant:
		s = ErrPending
	case proto.CodeEpochChanged:
		s = ErrEpochChanged
	case proto.CodeGroupKeyPending:
		s = ErrGroupKeyPending
	case proto.CodeGroupChanged:
		s = ErrGroupChanged
	}
	return &ServerError{sentinel: s, E: e}
}

// ServerError is a refusal by the server.
type ServerError struct {
	sentinel error
	E        *proto.Error
}

func (e *ServerError) Error() string   { return e.sentinel.Error() + ": " + e.E.Msg }
func (e *ServerError) Unwrap() []error { return []error{e.sentinel, e.E} }

func isCode(err error, code uint16) bool {
	var se *ServerError
	return errors.As(err, &se) && se.E.Code == code
}

// Conn is one authenticated connection to the server (*transport.Conn).
type Conn interface {
	ReadFrame() (uint16, []byte, error)
	WriteFrame(uint16, []byte) error
	SetDeadline(time.Time) error
	Close() error
}

// DialFunc connects to the server at addr as signer, checking that the
// server's key is node, with the knock key knock (which it must not keep
// past its return).
type DialFunc func(ctx context.Context, addr string, signer crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error)

// Dial is the default DialFunc: transport.Dial with the server's key pinned.
func Dial(ctx context.Context, addr string, signer crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
	return DialAt(time.Now)(ctx, addr, signer, node, knock)
}

// DialAt is Dial with the knock's timestamp from now (a clock off by more
// than 90 s cannot knock; tests use it to stand for such a clock).
func DialAt(now func() time.Time) DialFunc {
	return func(ctx context.Context, addr string, signer crypto.Signer, node ed25519.PublicKey, knock []byte) (Conn, error) {
		cfg := transport.ClientTLS(signer, func(pub ed25519.PublicKey) error {
			if !pub.Equal(node) {
				return errors.New("not the team's server key")
			}
			return nil
		})
		c, err := transport.DialAt(ctx, addr, cfg, knock, now())
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}

// Event is a client-side refusal worth auditing (a forged or inconsistent
// head, an alarm that does not verify).
type Event struct{ Kind, Decision, Detail string }

// Config configures a Client.
type Config struct {
	TeamID  [16]byte
	Genesis [32]byte // the pinned genesis entry hash (zero: learn it)
	Addr    string   // the server's literal IP:port
	Node    ed25519.PublicKey
	Keys    *Keys
	Cache   *Cache // nil: empty
	Anchor  Anchor // the last head accepted before (zero: none)
	Inbox   Inbox
	Names   map[[16]byte]string // item names learnt before
	Now     func() time.Time    // wall clock (nil: time.Now().Round(0))
	Dial    DialFunc            // nil: Dial
	Audit   func(Event)         // called without any client lock held
}

// Client is a member's view of one team. Its methods are safe for
// concurrent use.
type Client struct {
	cfg  Config
	life context.Context
	stop context.CancelFunc
	// lastLogBytes (tests) is the log bytes the last walk counted
	// against maxSyncBytes, over all its pages.
	lastLogBytes atomic.Int64
	// waiting is the number of log entries the server reported beyond the
	// newest published head at the last successful Sync (Waiting).
	waiting atomic.Uint64

	syncMu sync.Mutex // one log fetch at a time (held across its I/O; Wipe never takes it)

	mu       sync.Mutex
	st       *teamlog.State      // verified, at head
	roles    teamlog.RoleHistory // admin roles by log size, genesis to st (rebuilt with st after each unlock)
	head     *teamlog.CoSigned
	leaves   [][32]byte
	hashes   [][32]byte // EntryHash of each entry
	keyHist  map[[32]byte]identity.Public
	nameHist map[[32]byte]string
	witHist  map[[32]byte]ed25519.PublicKey
	anchor   Anchor
	cursor   uint64
	inbox    Inbox
	items    map[[16]byte]proto.ItemInfo
	listed   bool // a ListItems succeeded: items is the server's list
	names    map[[16]byte]string
	lastSync time.Time
	// seenHead/seenAt: the newest head the server served and this
	// computer's clock when it arrived (ClockOffset), accepted or not.
	seenHead, seenAt time.Time
	// refused: group grants listed to this member that failed their check
	// (processGroupPass), with the log size they failed at: not fetched
	// again until the verified state moves (bounded by maxRefused).
	refused map[[16]byte]uint64
	// receipts: the chain records of this member's actions not yet
	// confirmed (receipts.go), oldest first; receiptsDropped: a drop past
	// MaxReceipts was reported. seenV: the index of each version receipt
	// confirmed since the unlock (noted once per item version).
	receipts        []Receipt
	receiptsDropped bool
	seenV           map[[24]byte]uint64
	// pendChanges: the membership changes the commits (Sync and refresh)
	// applied that the agent has not audited yet (PendingChanges,
	// ForgetChanges), in log order, at most MaxPendingChanges; past it the
	// newer ones are only counted (pendDropped, DroppedChanges).
	pendChanges []string
	pendDropped int
	// reports: bad-wrap reports waiting to be sent, and those sent
	// (P6-15, groupjobs.go); its own mutex.
	reports badReports
}

// New returns a client. It takes ownership of cfg.Keys and cfg.Cache
// (wiped by Wipe).
func New(cfg Config) (*Client, error) {
	if cfg.Keys == nil || len(cfg.Node) != ed25519.PublicKeySize || cfg.Addr == "" {
		return nil, errors.New("team: client config incomplete")
	}
	if cfg.Genesis == ([32]byte{}) || cfg.TeamID == ([16]byte{}) {
		// Never learn the team on first use: the genesis is pinned at
		// founding or by the invite code.
		return nil, errors.New("team: client config pins no team (genesis and team id required)")
	}
	if cfg.Cache == nil {
		cfg.Cache = NewCache()
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().Round(0) }
	}
	if cfg.Dial == nil {
		cfg.Dial = Dial
	}
	life, stop := context.WithCancel(context.Background())
	c := &Client{cfg: cfg, life: life, stop: stop, anchor: cfg.Anchor, inbox: cfg.Inbox,
		keyHist: map[[32]byte]identity.Public{}, nameHist: map[[32]byte]string{}, witHist: map[[32]byte]ed25519.PublicKey{},
		items: map[[16]byte]proto.ItemInfo{}, names: maps.Clone(cfg.Names), seenV: map[[24]byte]uint64{}}
	if c.names == nil {
		c.names = map[[16]byte]string{}
	}
	return c, nil
}

// Wipe zeroes the member's keys and cached grant parts and cancels every
// call in flight (they return ErrLocked). CPU only; it waits for no I/O.
func (c *Client) Wipe() {
	c.stop()
	c.cfg.Keys.Wipe()
	c.cfg.Cache.Wipe()
}

// Keys and Cache return the client's secret holders.
func (c *Client) Keys() *Keys   { return c.cfg.Keys }
func (c *Client) Cache() *Cache { return c.cfg.Cache }

// TeamID is the pinned team.
func (c *Client) TeamID() [16]byte { return c.cfg.TeamID }

// Addr and Node are the server's address and key.
func (c *Client) Addr() string            { return c.cfg.Addr }
func (c *Client) Node() ed25519.PublicKey { return c.cfg.Node }

// State returns the verified state (nil before the first Sync). It must
// not be modified.
func (c *Client) State() *teamlog.State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st
}

// Head returns the newest accepted head and when it was accepted.
func (c *Client) Head() (*teamlog.CoSigned, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.head, c.lastSync
}

// Anchor is the newest accepted head's size and root (persist it).
func (c *Client) Anchor() Anchor {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.anchor
}

// Inbox returns a copy of the inbox.
func (c *Client) Inbox() Inbox {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Inbox{Requests: slices.Clone(c.inbox.Requests), Joins: slices.Clone(c.inbox.Joins), Alarms: slices.Clone(c.inbox.Alarms),
		Alerts: slices.Clone(c.inbox.Alerts)}
}

// SetInbox replaces the inbox.
func (c *Client) SetInbox(in Inbox) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.inbox = in
}

// Names returns the item names this member learnt (by writing or opening
// items).
func (c *Client) Names() map[[16]byte]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.names)
}

// Items returns the item metadata of the last ListItems.
func (c *Client) Items() map[[16]byte]proto.ItemInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.items)
}

// ListedItems is Items, with ok false until a ListItems succeeded (the
// empty map is then "not listed", not "no items").
func (c *Client) ListedItems() (l map[[16]byte]proto.ItemInfo, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.items), c.listed
}

// Member returns a member's public identity and name from the log's key
// history (removed members included); ok false if never a member.
func (c *Client) Member(id [32]byte) (identity.Public, string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.keyHist[id]
	return p, c.nameHist[id], ok
}

// MemberName is a member's directory name, or a short key id.
func (c *Client) MemberName(id [32]byte) string {
	if _, n, ok := c.Member(id); ok && n != "" {
		return n
	}
	return fmt.Sprintf("%x", id[:6])
}

// noteNameLocked records an item's name, keeping at most MaxNames (an
// arbitrary other one goes when full). c.mu held.
func (c *Client) noteNameLocked(id [16]byte, name string) {
	if _, ok := c.names[id]; !ok && len(c.names) >= MaxNames {
		for k := range c.names {
			delete(c.names, k)
			break
		}
	}
	c.names[id] = name
}

// Now is the client's wall clock.
func (c *Client) Now() time.Time { return c.cfg.Now() }

// audit reports e to the agent. Lock order (B9): the agent's Audit
// callback takes the agent's s.mu, and the agent calls into this client
// while holding s.mu, so audit must never run with c.mu or a Keys or
// Cache mutex held (every caller, fetchVerified and processMail, runs
// outside them). It may run with c.syncMu held (Sync, refresh, which GroupKey,
// PrepareApprove, Use and GroupJobs call on a lagging state): the
// agent never calls those with s.mu held, so s.mu is never taken under
// c.syncMu by one goroutine while another waits for c.syncMu under s.mu.
func (c *Client) audit(e Event) {
	if c.cfg.Audit != nil {
		c.cfg.Audit(e)
	}
}

// ---- connections ----

type session struct {
	c    *Client
	ctx  context.Context
	conn Conn
	stop func()
}

// open dials the server for one operation. ctx and the client's life both
// cancel it: the connection is closed, so a blocked read returns at once.
func (c *Client) open(ctx context.Context) (*session, error) {
	if c.life.Err() != nil {
		return nil, ErrLocked
	}
	knock, _, err := c.cfg.Keys.Knock()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	stopLife := context.AfterFunc(c.life, cancel)
	conn, err := c.cfg.Dial(ctx, c.cfg.Addr, c.cfg.Keys.Signer(), c.cfg.Node, knock)
	secmem.Wipe(knock) // this dial's own copy: owned and wiped here
	if err != nil {
		stopLife()
		cancel()
		return nil, dialErr(c.life, err)
	}
	stopConn := context.AfterFunc(ctx, func() { conn.Close() })
	return &session{c: c, ctx: ctx, conn: conn, stop: func() {
		stopConn()
		stopLife()
		cancel()
	}}, nil
}

func dialErr(life context.Context, err error) error {
	switch {
	case life.Err() != nil:
		return ErrLocked
	case errors.Is(err, transport.ErrPeer):
		return fmt.Errorf("%w: %v", ErrTLSRefused, err)
	case errors.Is(err, transport.ErrNotCoffer):
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	return err
}

func (s *session) close() {
	s.stop()
	s.conn.Close()
}

// fail maps an I/O error: ErrLocked once the client was wiped.
func (s *session) fail(err error) error {
	if s.c.life.Err() != nil {
		return ErrLocked
	}
	if s.ctx.Err() != nil {
		return s.ctx.Err()
	}
	if errors.Is(err, transport.ErrPeer) {
		return fmt.Errorf("%w: %v", ErrTLSRefused, err)
	}
	return err
}

// call sends one request and reads its response.
func (s *session) call(typ uint16, body []byte) ([]byte, error) {
	return call(s.conn, s.fail, typ, body)
}

func call(conn Conn, fail func(error) error, typ uint16, body []byte) ([]byte, error) {
	conn.SetDeadline(time.Now().Add(RequestTimeout))
	if err := conn.WriteFrame(typ, body); err != nil {
		return nil, fail(err)
	}
	rt, rb, err := conn.ReadFrame()
	if err != nil {
		return nil, fail(err)
	}
	switch rt {
	case proto.TypeError:
		e, err := proto.UnmarshalError(rb)
		if err != nil {
			return nil, fmt.Errorf("team: malformed refusal: %w", err)
		}
		return nil, serverErr(e)
	case proto.Resp(typ):
		return rb, nil
	}
	return nil, fmt.Errorf("team: unexpected response type %#x", rt)
}

// do opens a session, runs fn and closes it.
func (c *Client) do(ctx context.Context, fn func(s *session) error) error {
	s, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer s.close()
	err = fn(s)
	if err != nil && c.life.Err() != nil {
		return ErrLocked
	}
	return err
}

// ---- sync and verification ----

// snapshot is the verified state a log fetch starts from.
type snapshot struct {
	st             *teamlog.State
	roles          teamlog.RoleHistory // clipped: a walk's Notes never reach the committed one
	head           *teamlog.CoSigned   // the last accepted head (nil: none since this client started)
	leaves, hashes [][32]byte
	anchor         Anchor
	cursor         uint64
}

func (c *Client) snap() snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return snapshot{st: c.st, roles: c.roles.Clip(), head: c.head, leaves: c.leaves[:len(c.leaves):len(c.leaves)],
		hashes: c.hashes[:len(c.hashes):len(c.hashes)], anchor: c.anchor, cursor: c.cursor}
}

// verified is the outcome of checking new log entries and heads.
type verified struct {
	st             *teamlog.State
	roles          teamlog.RoleHistory
	head           teamlog.CoSigned
	leaves, hashes [][32]byte
	keys           map[[32]byte]identity.Public
	names          map[[32]byte]string
	wits           map[[32]byte]ed25519.PublicKey
	// changes: what the entries past the anchor changed of this member's
	// memberships and roles (memberChanges), in log order.
	changes []string
}

// walker verifies a log as its entries arrive (A2: nothing but the
// leaf and entry hashes and the state is kept): each entry is decoded and
// applied at once, a bad one refuses the rest, and the total bytes of one
// Sync are capped. Handover heads are checked at their sizes; when the
// server's handovers run out before a second witness change (it pages
// them, MaxHandovers), the walk stops at the last handover accepted and
// the caller asks again from there, still in memory (A3).
type walker struct {
	c         *Client
	v         *verified
	prev      *teamlog.State    // the state at the last accepted head
	last      *teamlog.TreeHead // the last accepted head (nil: none known)
	handovers []teamlog.CoSigned
	hi        int
	now       time.Time
	bytes     int
	anchor    Anchor
	pendKeys  map[[32]byte]identity.Public // noted since the last accepted head
	pendNames map[[32]byte]string
	pendWits  map[[32]byte]ed25519.PublicKey
	handed    *verified // the log up to the last handover accepted in this walk
	stopped   bool      // the walk stopped at handed (paging)
}

// maxSyncBytes caps the log bytes one Sync fetches (A2; a var for tests).
var maxSyncBytes = 64 << 20

func (c *Client) newWalker(b snapshot, handovers []teamlog.CoSigned, now time.Time) *walker {
	w := &walker{c: c, v: &verified{st: b.st, roles: b.roles, leaves: b.leaves, hashes: b.hashes, keys: map[[32]byte]identity.Public{},
		names: map[[32]byte]string{}, wits: map[[32]byte]ed25519.PublicKey{}},
		prev: b.st, handovers: handovers, now: now, anchor: b.anchor}
	if b.head != nil {
		w.last = &b.head.Head
	}
	w.resetPend()
	for w.hi < len(handovers) && handovers[w.hi].Head.Size <= uint64(len(b.leaves)) {
		w.hi++ // already behind us
	}
	return w
}

func (w *walker) resetPend() {
	w.pendKeys, w.pendNames, w.pendWits = map[[32]byte]identity.Public{}, map[[32]byte]string{}, map[[32]byte]ed25519.PublicKey{}
}

func (w *walker) acceptPend() {
	maps.Copy(w.v.keys, w.pendKeys)
	maps.Copy(w.v.names, w.pendNames)
	maps.Copy(w.v.wits, w.pendWits)
	w.resetPend()
}

// add applies one entry. It returns stop=true when the walk ends at the
// last handover accepted (the server paged its handovers).
func (w *walker) add(raw []byte) (stop bool, err error) {
	v := w.v
	seq := len(v.leaves)
	if w.bytes += len(raw); w.bytes > maxSyncBytes {
		return false, fmt.Errorf("%w: the log fetched exceeds %d bytes in one sync", ErrHead, maxSyncBytes)
	}
	e, err := teamlog.UnmarshalEntry(raw)
	if err == nil && !bytes.Equal(e.Marshal(), raw) {
		err = errors.New("entry not in canonical form")
	}
	var ns *teamlog.State
	if err == nil {
		ns, err = teamlog.Apply(v.st, e)
	}
	if err != nil {
		return false, fmt.Errorf("%w: log entry %d refused: %v", ErrHead, seq, err)
	}
	c := w.c
	if v.st == nil && (ns.TeamID != c.cfg.TeamID || ns.GenesisHash != c.cfg.Genesis) {
		return false, fmt.Errorf("%w: the log's genesis is not the pinned team's", ErrHead)
	}
	if w.prev != nil && ns.WitnessEpoch > w.prev.WitnessEpoch+1 && w.hi == len(w.handovers) && w.handed != nil {
		// A second witness change with no handover left: paged.
		w.stopped = true
		return true, nil
	}
	w.notePend(e)
	// Only entries past the anchor were not applied before (a client
	// replays the log from the genesis after each unlock).
	if v.st != nil && uint64(seq) >= w.anchor.Size {
		v.changes = append(v.changes, memberChanges(v.st, ns, c.cfg.Keys.KeyID())...)
	}
	v.leaves = append(v.leaves, merkle.LeafHash(raw))
	v.hashes = append(v.hashes, teamlog.EntryHash(e.Kind, e.Body))
	v.roles.Note(v.st, ns, e.Kind)
	v.st = ns
	if w.prev == nil {
		w.prev = ns // R20: a replay from genesis starts the walk after the genesis
		w.acceptPend()
	}
	for w.hi < len(w.handovers) && w.handovers[w.hi].Head.Size == ns.Seq {
		h := w.handovers[w.hi]
		if err := teamlog.CheckHandoverHead(w.prev, ns, h, w.now); err != nil {
			return false, headErr("handover head", err)
		}
		if merkle.Root(v.leaves) != h.Head.Root {
			return false, fmt.Errorf("%w: a handover head's root is not the root of the log received", ErrHead)
		}
		if err := w.checkAnchor(); err != nil {
			return false, err
		}
		if err := w.checkChains(h.Head); err != nil {
			return false, err
		}
		w.prev, w.last = ns, &h.Head
		w.hi++
		w.acceptPend()
		w.handed = &verified{st: ns, roles: v.roles.Clip(), head: h, leaves: v.leaves[:len(v.leaves):len(v.leaves)],
			hashes: v.hashes[:len(v.hashes):len(v.hashes)], keys: maps.Clone(v.keys), names: maps.Clone(v.names), wits: maps.Clone(v.wits),
			changes: slices.Clone(v.changes)}
	}
	return false, nil
}

func (w *walker) notePend(e teamlog.Entry) {
	tmp := &verified{keys: w.pendKeys, names: w.pendNames, wits: w.pendWits}
	tmp.noteKeys(e)
}

// checkAnchor refuses a log that does not extend the one accepted before.
func (w *walker) checkAnchor() error {
	if a := w.anchor; a.Size > 0 && uint64(len(w.v.leaves)) >= a.Size && merkle.Root(w.v.leaves[:a.Size]) != a.Root {
		return fmt.Errorf("%w: the log does not extend the one accepted before (a fork)", ErrHead)
	}
	return nil
}

// checkChains refuses a head whose shard chains shrank or forked since the
// last head accepted (P6-3).
func (w *walker) checkChains(h teamlog.TreeHead) error {
	if w.last == nil {
		return nil
	}
	if err := teamlog.CheckChainGrowth(*w.last, h); err != nil {
		return headErr("head", err)
	}
	return nil
}

// finish checks the newest head against the full walk.
func (w *walker) finish(newest teamlog.CoSigned) (*verified, error) {
	v := w.v
	if v.st == nil {
		return nil, fmt.Errorf("%w: empty log", ErrHead)
	}
	if uint64(len(v.leaves)) != newest.Head.Size {
		return nil, fmt.Errorf("%w: %d entries for a head of size %d", ErrHead, len(v.leaves), newest.Head.Size)
	}
	if err := teamlog.CheckHead(w.prev, v.st, newest, w.now); err != nil {
		return nil, headErr("head", err)
	}
	if merkle.Root(v.leaves) != newest.Head.Root {
		return nil, fmt.Errorf("%w: the head's root is not the root of the log received", ErrHead)
	}
	if err := w.checkAnchor(); err != nil {
		return nil, err
	}
	if err := w.checkChains(newest.Head); err != nil {
		return nil, err
	}
	w.acceptPend()
	v.head = newest
	return v, nil
}

// verifyLog verifies entries (the log from len(b.leaves) to newest's
// size) on b in one walk (tests and small logs).
func (c *Client) verifyLog(b snapshot, entries [][]byte, newest teamlog.CoSigned, handovers []teamlog.CoSigned, now time.Time) (*verified, error) {
	if err := checkNewest(b, newest); err != nil {
		return nil, err
	}
	w := c.newWalker(b, handovers, now)
	for _, raw := range entries {
		if stop, err := w.add(raw); err != nil {
			return nil, err
		} else if stop {
			return nil, fmt.Errorf("%w: handover heads missing", ErrHead)
		}
	}
	return w.finish(newest)
}

func checkNewest(b snapshot, newest teamlog.CoSigned) error {
	if newest.Head.Size < uint64(len(b.leaves)) || newest.Head.Size < b.anchor.Size {
		return fmt.Errorf("%w: the head (size %d) is older than one already accepted (size %d)", ErrHead,
			newest.Head.Size, max(uint64(len(b.leaves)), b.anchor.Size))
	}
	return nil
}

// headErr wraps a head refusal, pointing at the clock when the head's
// time is what failed (N8).
func headErr(what string, err error) error {
	if errors.Is(err, teamlog.ErrHeadTime) {
		return fmt.Errorf("%w: %s: %v (if this persists, check this computer's clock)", ErrHead, what, err)
	}
	return fmt.Errorf("%w: %s: %v", ErrHead, what, err)
}

// noteKeys records the keys an entry introduces (R24: removed members'
// keys stay known for VerifyStored; N15: every witness ever, for alarms).
func (v *verified) noteKeys(e teamlog.Entry) {
	switch e.Kind {
	case teamlog.KindGenesis:
		var g teamlog.Genesis
		if g.Unmarshal(e.Body) == nil {
			for _, f := range g.Founders {
				id := wire.KeyID(f.Public.Sign)
				v.keys[id], v.names[id] = f.Public, f.Name
			}
			for _, w := range g.Witnesses {
				v.wits[wire.KeyID(w)] = w
			}
		}
	case teamlog.KindMemberAdd:
		var m teamlog.MemberAdd
		if m.Unmarshal(e.Body) == nil {
			id := wire.KeyID(m.Member.Sign)
			v.keys[id], v.names[id] = m.Member, m.Name
		}
	case teamlog.KindWitnessSet:
		var w teamlog.WitnessSet
		if w.Unmarshal(e.Body) == nil {
			for _, k := range w.Witnesses {
				v.wits[wire.KeyID(k)] = k
			}
		}
	}
}

// commit installs a verified log. Call with c.mu held.
func (c *Client) commitLocked(v *verified, now time.Time) {
	c.st, c.roles, c.head, c.leaves, c.hashes = v.st, v.roles, &v.head, v.leaves, v.hashes
	maps.Copy(c.keyHist, v.keys)
	maps.Copy(c.nameHist, v.names)
	maps.Copy(c.witHist, v.wits)
	c.anchor = Anchor{Size: v.head.Head.Size, Root: v.head.Head.Root}
	c.lastSync = now
}

// streamLog fetches entries [from, to) and feeds them to w batch by batch.
// stop reports that w stopped at a handover (paging).
func (s *session) streamLog(w *walker, from, to uint64) (stop bool, err error) {
	for rounds := 0; from < to; rounds++ {
		if rounds > maxLogRounds {
			return false, fmt.Errorf("%w: log fetch does not end", ErrHead)
		}
		b, err := s.call(proto.TypeGetLog, proto.GetLog{From: from, To: to}.Marshal())
		if err != nil {
			return false, err
		}
		le, err := proto.UnmarshalLogEntries(b)
		if err != nil {
			return false, fmt.Errorf("%w: malformed log entries: %v", ErrHead, err)
		}
		if len(le.Entries) == 0 || uint64(len(le.Entries)) > to-from {
			return false, fmt.Errorf("%w: wrong number of log entries", ErrHead)
		}
		for _, raw := range le.Entries {
			if stop, err := w.add(raw); err != nil || stop {
				return stop, err
			}
		}
		from += uint64(len(le.Entries))
	}
	return false, nil
}

// maxHandoverPages bounds the handover pages one Sync follows.
const maxHandoverPages = 1 << 10

// fetchVerified asks for the newest head (and, with mail, the mailbox from
// cursor) and verifies the log up to it on b. When the server pages its
// handover heads, the walk goes on from the last handover accepted, in
// memory: nothing is committed until the newest head verifies, and the
// anchor checked is the original one throughout. Every refusal is
// audited.
func (c *Client) fetchVerified(s *session, b snapshot, cursor uint64) (*verified, proto.SyncResp, error) {
	v, r, err := c.fetchPages(s, b, cursor)
	if err != nil && !errors.Is(err, ErrLocked) && c.life.Err() == nil && (errors.Is(err, ErrHead) || errors.Is(err, ErrNoHead)) {
		c.audit(Event{Kind: "team-sync", Decision: "refused", Detail: err.Error()})
	}
	return v, r, err
}

func (c *Client) fetchPages(s *session, b snapshot, cursor uint64) (*verified, proto.SyncResp, error) {
	// Key, name and witness history proved by earlier pages.
	keys, names, wits := map[[32]byte]identity.Public{}, map[[32]byte]string{}, map[[32]byte]ed25519.PublicKey{}
	var changes []string // and the membership changes
	total := 0           // log bytes over every page: the cap is per Sync (A2)
	for range maxHandoverPages {
		rb, err := s.call(proto.TypeSync, proto.Sync{SinceSize: uint64(len(b.leaves)), Cursor: cursor}.Marshal())
		if err != nil {
			return nil, proto.SyncResp{}, err
		}
		r, err := proto.UnmarshalSyncResp(rb)
		if err != nil {
			return nil, r, fmt.Errorf("%w: malformed sync response: %v", ErrHead, err)
		}
		if r.Head == nil {
			return nil, r, ErrNoHead
		}
		c.noteHeadTime(r.Head.Head.Time)
		if err := checkNewest(b, *r.Head); err != nil {
			return nil, r, err
		}
		w := c.newWalker(b, r.Handovers, c.Now())
		w.bytes = total
		stop, err := s.streamLog(w, uint64(len(b.leaves)), r.Head.Head.Size)
		total = w.bytes
		if err != nil {
			return nil, r, err
		}
		if !stop {
			c.lastLogBytes.Store(int64(total))
			v, err := w.finish(*r.Head)
			if v != nil {
				for k, x := range keys {
					if _, ok := v.keys[k]; !ok {
						v.keys[k] = x
					}
				}
				for k, x := range names {
					if _, ok := v.names[k]; !ok {
						v.names[k] = x
					}
				}
				maps.Copy(v.wits, wits)
				v.changes = append(changes, v.changes...)
			}
			return v, r, err
		}
		// Paged: go on from the last handover accepted, in memory only.
		// Nothing is committed until the newest head verifies, and the
		// original anchor stays the one checked on every page and at the
		// end, so paging can never lower it.
		h := w.handed
		maps.Copy(keys, h.keys)
		maps.Copy(names, h.names)
		maps.Copy(wits, h.wits)
		changes = h.changes
		b = snapshot{st: h.st, roles: h.roles.Clip(), head: &h.head, leaves: h.leaves, hashes: h.hashes, anchor: b.anchor, cursor: b.cursor}
		if c.life.Err() != nil {
			return nil, r, ErrLocked
		}
	}
	return nil, proto.SyncResp{}, fmt.Errorf("%w: handover pages do not end", ErrHead)
}

// SyncResult is what a Sync changed, for the agent to persist before it
// acknowledges the mail (Ack, R27).
type SyncResult struct {
	Head       teamlog.TreeHead
	Granted    [][16]byte // new grants (in the cache, without parts)
	Removed    [][16]byte // grants dropped: revoked, expired or no longer valid
	DropParts  [][16]byte // grants whose cached parts were dropped (TLS refusal)
	Requests   int        // access requests added to the inbox
	Joins      int        // join requests added to the inbox
	Alarms     []Alarm    // witness alarms, verified (N15)
	Alerts     []Alert    // server alerts, verified (P6-8); kept in Inbox.Alerts
	Knock      bool       // a newer knock key was installed (persist Keys.Knock)
	InboxDirty bool
	Next       uint64 // acknowledge up to here once persisted
	More       bool   // more mail waits: Sync again
	// Waiting is how many log entries the server holds beyond the newest
	// published head: appended, but not yet co-signed by a quorum of the
	// witnesses, so not in the verified state. The count is the server's
	// own claim (not verified); it is shown, never acted on.
	Waiting uint64
	// Rerequest lists the grants of Removed dropped because the policy now
	// needs more approvals than they carry (k raised, P2-15), or an
	// approver joined the grantee group (P3-6): the member must request
	// access again. It is a subset of Removed.
	Rerequest [][16]byte
	// Stuck lists the stuck tiers (fewer than k+1 admins: no new
	// approvals, P2-7) of the scopes this member administers (P2-19).
	Stuck []teamlog.StuckTier
	// Confirmed is how many receipts the accepted head's chain confirmed,
	// and Missing the receipts found missing (checkReceipts): they stay
	// listed until ForgetReceipts, which the agent calls once it has
	// audited them.
	Confirmed int
	Missing   []Receipt
	// Changes is one line for each change a log entry applied by this
	// sync (or by an earlier sync or refresh, not yet forgotten) made to
	// this member's scope or group memberships or admin roles, e.g.
	// "added to group ops/oncall": PendingChanges after the commit.
	Changes []string
	// Rules is the alert thresholds settings the server holds, each
	// checked as Settings checks them, read in the sync's own session
	// when this member is a team admin on the verified state (T6 M1);
	// RulesRead is whether they were read (false: not an admin, or the
	// read failed, which fails nothing else).
	Rules     []VerifiedSetting
	RulesRead bool
}

// PendingChanges returns the membership changes committed (by a Sync or
// a refresh) and not yet forgotten, in log order. The agent audits them
// before it persists the anchor that moved past their entries, then
// calls ForgetChanges: a lock in between loses none.
func (c *Client) PendingChanges() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.pendChanges)
}

// ForgetChanges drops the first n pending changes (those PendingChanges
// returned and the agent audited).
func (c *Client) ForgetChanges(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pendChanges = c.pendChanges[min(n, len(c.pendChanges)):]
}

// MaxPendingChanges caps the changes kept for the agent's audit while it
// keeps failing: the oldest are kept, the newer only counted.
const MaxPendingChanges = 4096

// pendingChangesCap is MaxPendingChanges; SetPendingChangesCapForTest
// (testhooks) lowers it for other packages' tests, while clients run.
var pendingChangesCap atomic.Int64

func init() { pendingChangesCap.Store(MaxPendingChanges) }

// DroppedChanges is how many changes were not kept past
// MaxPendingChanges since the agent last forgot them
// (ForgetDroppedChanges): it audits the count in one line.
func (c *Client) DroppedChanges() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pendDropped
}

// ForgetDroppedChanges subtracts n (a count DroppedChanges returned and
// the agent audited) from the dropped changes.
func (c *Client) ForgetDroppedChanges(n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pendDropped -= min(n, c.pendDropped)
}

// addChangesLocked keeps lines for the agent's audit, up to
// MaxPendingChanges, and counts the rest. c.mu held.
func (c *Client) addChangesLocked(lines []string) {
	room := max(0, int(pendingChangesCap.Load())-len(c.pendChanges))
	keep := min(room, len(lines))
	c.pendChanges = append(c.pendChanges, lines[:keep]...)
	c.pendDropped += len(lines) - keep
}

// Waiting returns SyncResult.Waiting of the last successful Sync.
func (c *Client) Waiting() uint64 { return c.waiting.Load() }

// Sync fetches the log up to the server's newest co-signed head, verifies
// it (see the package comment) and processes the mailbox from the cursor.
// The state changes only if every check passes. On a TLS refusal the
// cached grant parts are dropped (fail closed: a member the server refuses
// may have been removed), and res.DropParts lists them.
func (c *Client) Sync(ctx context.Context) (*SyncResult, error) {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	b := c.snap()
	res := &SyncResult{}
	var v *verified
	var r proto.SyncResp
	versions := map[[24]byte][]byte{}
	views := map[[16]byte]proto.GrantView{}
	var gp groupPass
	rulesReq := proto.SettingsReq{Kind: proto.SettingAlertRules}
	var rulesList []proto.SettingEntry
	var rulesRead bool
	err := c.do(ctx, func(s *session) error {
		var err error
		if v, r, err = c.fetchVerified(s, b, b.cursor); err != nil {
			return err
		}
		// This member's chain records (P6-6), against the head just
		// verified: the receipts of scopes it may no longer read first
		// (F27). A check the server fails keeps what it found
		// (checkReceipts); the rest of the sync goes on.
		c.dropReceiptsLeft(v.st)
		var cerr error
		res.Confirmed, res.Missing, cerr = c.checkReceipts(ctx, s, logChainRef(v.head.Head, c.cfg.TeamID), c.Now())
		if errors.Is(cerr, ErrLocked) {
			return cerr
		}
		// N13: a member still on its invite's knock key (created 0) takes
		// the team's current key over this, its first member session.
		if _, created, kerr := c.cfg.Keys.Knock(); kerr == nil && created == 0 && isMember(v.st, c.cfg.Keys.KeyID()) {
			if err := c.fetchKnock(s, res); err != nil {
				return err
			}
		}
		// The completed grants (MailGrant carries only the id, P2-11) and
		// the versions they cover, to check them.
		me := c.cfg.Keys.KeyID()
		for i, m := range r.Mail {
			if m.Kind != proto.MailGrant || len(m.Body) != 16 {
				continue
			}
			id := [16]byte(m.Body)
			if _, ok := views[id]; ok {
				continue
			}
			view, err := s.getGrant(id)
			var raw []byte
			if err == nil {
				views[id] = view
				app, _, aerr := decodeApproval(view.Approvals[0].Signed)
				if aerr != nil || app.Grantee != me {
					continue
				}
				if _, ok := versions[verKey(app.ItemID, app.V)]; ok {
					continue
				}
				if _, raw, err = s.getVersionWith(app.ItemID, app.V, v.keys, c); err == nil {
					versions[verKey(app.ItemID, app.V)] = raw
				}
			}
			if errors.Is(err, ErrLocked) {
				return err
			}
			if errors.Is(err, errTransient) {
				// A transient failure (the connection): this notice and
				// the mail after it are not processed and not acknowledged
				// (Next stays below it), so they come again next Sync.
				delete(views, id)
				r.Next, r.More = m.Seq, true
				r.Mail = r.Mail[:i]
				break
			}
		}
		// The grants of this member's groups (P3-8): listed, not mailed.
		if len(v.st.GroupsOf(me)) > 0 {
			gp = s.groupPass(v.st.Seq, v.keys, views, versions)
			if errors.Is(gp.err, ErrLocked) {
				return gp.err
			}
		}
		// A team admin's alert thresholds, last and in this session (no
		// second handshake), on the last page only: a failure here fails
		// nothing else.
		if v.st.TeamAdmins[me] && !r.More {
			sb, err := s.call(proto.TypeSettings, rulesReq.Marshal())
			if errors.Is(err, ErrLocked) {
				return err
			}
			if err == nil {
				if l, err := proto.UnmarshalSettingList(sb); err == nil {
					rulesList, rulesRead = l.Entries, true
				}
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrTLSRefused) {
			res.DropParts = c.cfg.Cache.DropParts()
		}
		res.Confirmed, res.Missing = 0, nil
		return res, err
	}
	now := c.Now()
	c.mu.Lock()
	if c.life.Err() != nil {
		c.mu.Unlock()
		res.Confirmed, res.Missing = 0, nil
		return res, ErrLocked
	}
	c.commitLocked(v, now)
	c.addChangesLocked(v.changes)
	res.Changes = slices.Clone(c.pendChanges)
	st, roles := c.st, c.roles.Clip()
	c.mu.Unlock()
	if rulesRead { // checked on the state just committed, as Settings does
		res.RulesRead = true
		res.Rules = make([]VerifiedSetting, 0, len(rulesList))
		for _, e := range rulesList {
			res.Rules = append(res.Rules, c.verifySetting(st, &roles, rulesReq, e))
		}
	}
	res.Head = v.head.Head
	res.Next, res.More = r.Next, r.More
	if r.LogSize > v.head.Head.Size {
		res.Waiting = r.LogSize - v.head.Head.Size
	}
	c.waiting.Store(res.Waiting)
	c.processMail(r.Mail, versions, views, res, now)
	c.processGroupPass(gp, versions, views, res, now)
	c.pruneJoins(res)
	c.revalidate(res, now)
	res.Stuck = stuckOf(v.st, c.cfg.Keys.KeyID())
	if c.life.Err() != nil {
		return res, ErrLocked
	}
	return res, nil
}

// refresh brings the verified state up to the newest head without
// touching the mailbox (N10 retries).
func (c *Client) refresh(ctx context.Context) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	b := c.snap()
	var v *verified
	err := c.do(ctx, func(s *session) error {
		var err error
		v, _, err = c.fetchVerified(s, b, ^uint64(0))
		return err
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.life.Err() != nil {
		c.mu.Unlock()
		return ErrLocked
	}
	c.commitLocked(v, c.Now())
	// The anchor moved past these entries: their changes wait for the
	// agent's audit (PendingChanges) before it persists the anchor.
	c.addChangesLocked(v.changes)
	c.mu.Unlock()
	c.dropReceiptsLeft(v.st)
	return nil
}

func verKey(item [16]byte, v uint64) [24]byte {
	var k [24]byte
	copy(k[:], item[:])
	for i := range 8 {
		k[16+i] = byte(v >> (8 * i))
	}
	return k
}

func decodeApproval(b []byte) (items.Approval, wire.Signed, error) {
	sa, err := wire.UnmarshalSigned(b)
	if err != nil {
		return items.Approval{}, wire.Signed{}, err
	}
	if sa.Domain != items.DomainApproval {
		return items.Approval{}, wire.Signed{}, errors.New("team: not an approval")
	}
	app, err := items.UnmarshalApproval(sa.Body)
	return app, sa, err
}

// processMail handles one batch of mail on the verified state, with the
// grants and versions Sync fetched for its MailGrant notices.
func (c *Client) processMail(mail []proto.Mail, versions map[[24]byte][]byte, views map[[16]byte]proto.GrantView, res *SyncResult, now time.Time) {
	me := c.cfg.Keys.KeyID()
	st := c.State()
	for _, m := range mail {
		switch m.Kind {
		case proto.MailRequest:
			rs, err := proto.UnmarshalReasoned(m.Body, proto.MaxBodyPostRequest, 1)
			if err != nil {
				continue
			}
			sr, err := wire.UnmarshalSigned(rs.Signed)
			if err != nil {
				continue
			}
			if _, err := items.VerifyRequest(st, sr); err != nil {
				continue
			}
			if c.addInbox(func(in *Inbox) *[][]byte { return &in.Requests }, m.Body, MaxInboxRequests) {
				res.Requests++
				res.InboxDirty = true
			}
		case proto.MailJoin:
			j, err := proto.UnmarshalJoin(m.Body)
			if err != nil {
				continue
			}
			if _, err := identity.UnmarshalPublic(j.Public); err != nil {
				continue
			}
			if c.addInbox(func(in *Inbox) *[][]byte { return &in.Joins }, m.Body, MaxInboxJoins) {
				res.Joins++
				res.InboxDirty = true
			}
		case proto.MailAlarm:
			a, err := c.VerifyAlarm(m.Body)
			if err != nil {
				c.audit(Event{Kind: "team-alarm", Decision: "refused", Detail: err.Error()})
				continue
			}
			res.Alarms = append(res.Alarms, a)
			if c.addInbox(func(in *Inbox) *[][]byte { return &in.Alarms }, m.Body, MaxInboxAlarms) {
				res.InboxDirty = true
			}
		case proto.MailAlert:
			a, err := c.VerifyAlert(m.Body)
			if err != nil {
				c.audit(Event{Kind: "team-alert", Decision: "refused", Detail: err.Error()})
				continue
			}
			res.Alerts = append(res.Alerts, a)
			if c.addInbox(func(in *Inbox) *[][]byte { return &in.Alerts }, m.Body, MaxInboxAlerts) {
				res.InboxDirty = true
			}
		case proto.MailKnockKey:
			sl, err := proto.UnmarshalSealed(m.Body)
			if err != nil {
				continue
			}
			k, err := c.cfg.Keys.Open(proto.InfoKnock, sl.Sealed)
			if err != nil {
				continue
			}
			if c.cfg.Keys.SetKnock(k, int64(sl.N)) {
				res.Knock = true
			}
		case proto.MailRevoked:
			if len(m.Body) == 16 && c.cfg.Cache.Remove([16]byte(m.Body)) {
				res.Removed = append(res.Removed, [16]byte(m.Body))
			}
		case proto.MailGrant:
			if len(m.Body) != 16 {
				continue
			}
			id := [16]byte(m.Body)
			view, ok := views[id]
			if !ok {
				continue
			}
			if _, held := c.cfg.Cache.Get(id); held {
				continue
			}
			g, ok := grantOfView(view, me, versions)
			if !ok || c.grantValid(st, g, now) != nil {
				continue
			}
			c.cfg.Cache.Put(g)
			res.Granted = append(res.Granted, id)
		}
	}
}

// grantOfView builds the held grant of a GrantView for me: every approval
// (each with my envelope only) and the version it covers. It checks only
// the shape (every approval decodes, names the view's grant and me); the
// caller checks the grant (grantValid).
func grantOfView(v proto.GrantView, me [32]byte, versions map[[24]byte][]byte) (Grant, bool) {
	var g Grant
	for i, r := range v.Approvals {
		app, _, err := decodeApproval(r.Signed)
		if err != nil || app.GrantID != v.ID {
			return Grant{}, false
		}
		// A personal grant is to me; a group grant names the requester
		// as its grantee and is held by every member of the group, one
		// group for every approval (validGrant checks that I am in it).
		if app.Group == ([16]byte{}) && app.Grantee != me || i > 0 && app.Group != g.Group {
			return Grant{}, false
		}
		if i == 0 {
			g = Grant{GrantID: app.GrantID, ItemID: app.ItemID, V: app.V, Scope: app.Scope, Tier: uint8(app.Tier),
				Rights: app.Rights, Uses: app.Uses, Group: app.Group, NotAfter: app.NotAfter, Version: versions[verKey(app.ItemID, app.V)]}
		}
		g.NotAfter = min(g.NotAfter, app.NotAfter)
		var envs wire.Enc
		items.EncodeEnvelopes(&envs, items.EnvelopeFor(r.Envelopes, me))
		g.Approvals = append(g.Approvals, slices.Clone(r.Signed))
		g.Envelopes = append(g.Envelopes, envs.Out())
	}
	return g, len(g.Approvals) > 0
}

// addInbox appends x to one inbox list unless it is there; past max the
// oldest goes.
func (c *Client) addInbox(list func(*Inbox) *[][]byte, x []byte, max int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := list(&c.inbox)
	for _, y := range *l {
		if bytes.Equal(x, y) {
			return false
		}
	}
	*l = append(slices.Clone(*l), slices.Clone(x))
	if len(*l) > max {
		*l = slices.Clone((*l)[len(*l)-max:])
	}
	return true
}

// revalidate drops the grants that are no longer valid on the verified
// state at now: expired by the wall clock, or no longer allowed (the
// approver or the grantee left the scope; for a group grant, the group is
// gone or no longer holds this member). A grant that needs more approvals
// now (P2-15), or one of whose approvers joined the grantee group (P3-6),
// is also listed in Rerequest.
func (c *Client) revalidate(res *SyncResult, now time.Time) {
	st := c.State()
	for _, g := range c.cfg.Cache.List() {
		err := c.grantValid(st, g, now)
		if err == nil {
			continue
		}
		if c.cfg.Cache.Remove(g.GrantID) {
			res.Removed = append(res.Removed, g.GrantID)
			if errors.Is(err, ErrPending) || errors.Is(err, items.ErrApproverInGroup) {
				res.Rerequest = append(res.Rerequest, g.GrantID)
			}
		}
	}
}

// stuckOf is the stuck tiers on st of the scopes id administers.
func stuckOf(st *teamlog.State, id [32]byte) []teamlog.StuckTier {
	var out []teamlog.StuckTier
	for _, s := range st.Stuck() {
		if IsAdminOf(st, id, s.Scope) {
			out = append(out, s)
		}
	}
	return out
}

// grantValid checks a held grant against st at now (a future window at its
// start), by the wall clock.
func (c *Client) grantValid(st *teamlog.State, g Grant, now time.Time) error {
	_, _, err := c.validGrant(st, g, now)
	return err
}

// validGrant is grantValid, returning the verified version and the
// complete grant items.ValidGrant accepted (with policy k on st now).
func (c *Client) validGrant(st *teamlog.State, g Grant, now time.Time) (items.Version, items.Grant, error) {
	if st == nil {
		return items.Version{}, items.Grant{}, ErrNoHead
	}
	if now.Unix() >= g.NotAfter {
		return items.Version{}, items.Grant{}, ErrExpired
	}
	ver, err := c.verifyVersion(g.Version)
	if err != nil {
		return items.Version{}, items.Grant{}, err
	}
	if len(g.Approvals) == 0 || len(g.Approvals) > items.MaxShares {
		return items.Version{}, items.Grant{}, ErrNoGrant
	}
	sas := make([]wire.Signed, len(g.Approvals))
	for i, b := range g.Approvals {
		app, sa, err := decodeApproval(b)
		if err != nil {
			return items.Version{}, items.Grant{}, err
		}
		if app.GrantID != g.GrantID || app.Group != g.Group {
			return items.Version{}, items.Grant{}, ErrNoGrant
		}
		sas[i] = sa
	}
	// A group grant is held by the members of its live group (PF3-4: the
	// releasing member is checked, on the verified state): a member who
	// left it, or a group deleted, ends it here.
	if g.Group != ([16]byte{}) && !st.InGroup(g.Group, c.cfg.Keys.KeyID()) {
		return items.Version{}, items.Grant{}, fmt.Errorf("%w: not a member of the grant's group %x", ErrNoGrant, g.Group[:4])
	}
	at := now
	if nb := approvalNotBefore(g); nb > now.Unix() {
		at = time.Unix(nb, 0)
	}
	ig, err := items.ValidGrant(st, ver, sas, at)
	if err != nil {
		return items.Version{}, items.Grant{}, err
	}
	return ver, ig, nil
}

// ExpireGrants removes the grants past NotAfter by the wall clock and
// returns their ids (the agent deletes their vault items).
func (c *Client) ExpireGrants() [][16]byte {
	now := c.Now().Unix()
	var out [][16]byte
	for _, g := range c.cfg.Cache.List() {
		if now >= g.NotAfter && c.cfg.Cache.Remove(g.GrantID) {
			out = append(out, g.GrantID)
		}
	}
	return out
}

// verifyVersion checks a stored signed version with its author's key from
// the log's key history (R24: the author may have left since). It proves
// authorship only (N12).
func (c *Client) verifyVersion(b []byte) (items.Version, error) {
	return c.verifyVersionWith(b, nil)
}

func (c *Client) verifyVersionWith(b []byte, extra map[[32]byte]identity.Public) (items.Version, error) {
	s, err := wire.UnmarshalSigned(b)
	if err != nil {
		return items.Version{}, err
	}
	pre, err := items.UnmarshalVersion(s.Body)
	if err != nil {
		return items.Version{}, err
	}
	pub, ok := extra[pre.Author]
	if !ok {
		pub, _, ok = c.Member(pre.Author)
	}
	if !ok {
		return items.Version{}, fmt.Errorf("%w: the version's author is not in the log", ErrNotFound)
	}
	return items.VerifyStored(c.cfg.TeamID, s, pub.Sign)
}

// Ack acknowledges the mail below upTo, which the caller has persisted
// (R27), and moves the cursor.
func (c *Client) Ack(ctx context.Context, upTo uint64) error {
	c.mu.Lock()
	cur := c.cursor
	c.mu.Unlock()
	if upTo <= cur {
		return nil
	}
	err := c.do(ctx, func(s *session) error {
		_, err := s.call(proto.TypeMailAck, proto.MailAck{UpTo: upTo}.Marshal())
		return err
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.cursor = max(c.cursor, upTo)
	c.mu.Unlock()
	return nil
}

// Cursor is the mailbox cursor.
func (c *Client) Cursor() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cursor
}

// ---- alarms (N15) ----

// Alarm is a witness alarm this client verified: the witness's signature
// (by a witness key from the log's history), the team, and what its
// evidence shows against the log this client verified.
type Alarm struct {
	Witness  [32]byte
	Reason   string
	Time     int64
	Size     uint64
	Evidence []string
	Conflict bool // the evidence contradicts the log this client accepted
}

// VerifyAlarm checks a MailAlarm body.
func (c *Client) VerifyAlarm(body []byte) (Alarm, error) {
	s, err := wire.UnmarshalSigned(body)
	if err != nil {
		return Alarm{}, fmt.Errorf("team: malformed alarm: %w", err)
	}
	c.mu.Lock()
	pub, ok := c.witHist[s.Signer]
	leaves, hashes, st := c.leaves, c.hashes, c.st
	c.mu.Unlock()
	if s.Domain != proto.DomainAlarm || !ok {
		return Alarm{}, errors.New("team: alarm not signed by a witness of this team")
	}
	if err := s.Verify(pub); err != nil {
		return Alarm{}, fmt.Errorf("team: alarm signature: %w", err)
	}
	a, err := proto.UnmarshalAlarm(s.Body)
	if err != nil {
		return Alarm{}, fmt.Errorf("team: malformed alarm: %w", err)
	}
	if a.TeamID != c.cfg.TeamID {
		return Alarm{}, errors.New("team: alarm for another team")
	}
	out := Alarm{Witness: s.Signer, Reason: a.Reason, Time: a.Time, Size: a.Size}
	check := func(what string, raw []byte, sig func(teamlog.CoSigned) error) {
		if len(raw) == 0 {
			return
		}
		ch, err := proto.UnmarshalCoSigned(raw)
		if err != nil {
			out.Evidence = append(out.Evidence, what+": malformed")
			return
		}
		line := fmt.Sprintf("%s: size %d, root %x", what, ch.Head.Size, ch.Head.Root[:8])
		if err := sig(ch); err != nil {
			line += " (signature does not verify: " + err.Error() + ")"
		} else {
			line += " (signature verified)"
		}
		switch {
		case ch.Head.TeamID != c.cfg.TeamID || st != nil && ch.Head.GenesisHash != st.GenesisHash:
			line += "; for another log"
			out.Conflict = true
		case ch.Head.Size <= uint64(len(leaves)) && merkle.Root(leaves[:ch.Head.Size]) != ch.Head.Root:
			line += "; CONFLICTS with the log this client verified"
			out.Conflict = true
		case ch.Head.Size <= uint64(len(leaves)):
			line += "; matches the log this client verified"
		default:
			line += "; beyond the log this client verified"
		}
		out.Evidence = append(out.Evidence, line)
	}
	check("witness's last co-signed head", a.Signed, func(ch teamlog.CoSigned) error {
		for _, w := range ch.Witnesses {
			if w.Signer == s.Signer && w.Domain == teamlog.HeadDomain && bytes.Equal(w.Body, ch.Head.Marshal()) {
				return w.Verify(pub)
			}
		}
		return errors.New("no signature by this witness")
	})
	check("server-signed head seen", a.Seen, func(ch teamlog.CoSigned) error {
		if st == nil {
			return errors.New("no team state")
		}
		for _, n := range st.Nodes {
			if n.Role == teamlog.RoleLog && wire.KeyID(n.Key) == ch.Server.Signer &&
				ch.Server.Domain == teamlog.HeadDomain && bytes.Equal(ch.Server.Body, ch.Head.Marshal()) {
				return ch.Server.Verify(n.Key)
			}
		}
		return errors.New("not signed by the log node")
	})
	if a.HasEntry {
		line := fmt.Sprintf("refused entry #%d (%x)", a.EntryIndex, a.EntryHash[:8])
		switch {
		case a.EntryIndex < uint64(len(hashes)) && hashes[a.EntryIndex] == a.EntryHash:
			line += ": this client accepted that entry"
		case a.EntryIndex < uint64(len(hashes)):
			line += ": CONFLICTS: this client's log has another entry there"
			out.Conflict = true
		default:
			line += ": not in the log this client verified"
		}
		out.Evidence = append(out.Evidence, line)
	}
	return out, nil
}

// ---- items ----

// ListItems fetches the metadata of the current versions in this member's
// scopes.
func (c *Client) ListItems(ctx context.Context) ([]proto.ItemInfo, error) {
	var out []proto.ItemInfo
	err := c.do(ctx, func(s *session) error {
		var after [16]byte
		for range 1024 {
			b, err := s.call(proto.TypeListItems, proto.ListItems{After: after}.Marshal())
			if err != nil {
				return err
			}
			l, err := proto.UnmarshalItemList(b)
			if err != nil {
				return err
			}
			out = append(out, l.Items...)
			if !l.More || len(l.Items) == 0 {
				return nil
			}
			after = l.Items[len(l.Items)-1].ItemID
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.items = map[[16]byte]proto.ItemInfo{}
	for _, it := range out {
		c.items[it.ItemID] = it
	}
	c.listed = true
	c.mu.Unlock()
	return out, nil
}

// maxRotatePages caps the pages of one RotateList listing (a var for
// tests).
var maxRotatePages = 1024

// RotateList lists the rotation flags the server holds (P6-16) for q
// (q.After is ignored: every page is read, each asked strictly after the
// last flag read, a key cursor): those of q.Scope, or of every
// scope this member administers when it is empty; with q.All the
// resolved ones too; with q.Released every version released in the last
// 90 days instead (Reason 0). A member who administers none gets none.
// The flags are the server's notes, not signed: a listing that is out of
// order (chain.CompareFlags, strictly ascending across pages), repeats,
// or pages past maxRotatePages is refused (it could loop or repeat).
func (c *Client) RotateList(ctx context.Context, q proto.RotateListReq) ([]proto.FlagView, error) {
	q.After = nil
	if _, err := proto.UnmarshalRotateListReq(q.Marshal()); err != nil {
		return nil, err
	}
	if c.State() == nil {
		return nil, ErrNoHead
	}
	var out []proto.FlagView
	err := c.do(ctx, func(s *session) error {
		out = nil
		q := q
		for range maxRotatePages {
			b, err := s.call(proto.TypeRotateList, q.Marshal())
			if err != nil {
				return err
			}
			l, err := proto.UnmarshalRotateList(b)
			if err != nil {
				return err
			}
			for _, f := range l.Flags {
				if len(out) > 0 && chain.CompareFlags(out[len(out)-1].Flag, f.Flag) >= 0 {
					return fmt.Errorf("%w: the server's rotation list is out of order", ErrRefused)
				}
				if q.Released != (f.Reason == 0) {
					return fmt.Errorf("%w: the server's rotation list mixes releases and flags", ErrRefused)
				}
				out = append(out, f)
			}
			if !l.More {
				return nil
			}
			if len(l.Flags) == 0 {
				return fmt.Errorf("%w: the server's rotation list page is empty but says more follow", ErrRefused)
			}
			last := out[len(out)-1].Flag
			q.After = &last
		}
		return fmt.Errorf("%w: the server's rotation list runs past %d pages", ErrRefused, maxRotatePages)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// getGrant fetches a grant (GetGrant): a complete one of this member's, or
// any of a scope it administers. Nothing in it is verified here.
func (s *session) getGrant(id [16]byte) (proto.GrantView, error) {
	b, err := s.call(proto.TypeGetGrant, proto.GrantID{ID: id}.Marshal())
	if err != nil {
		if se := (*ServerError)(nil); !errors.As(err, &se) && !errors.Is(err, ErrLocked) {
			err = fmt.Errorf("%w: %w", errTransient, err)
		}
		return proto.GrantView{}, err
	}
	v, err := proto.UnmarshalGrantView(b)
	if err != nil {
		return proto.GrantView{}, err
	}
	if v.ID != id {
		return proto.GrantView{}, fmt.Errorf("%w: the server returned another grant", ErrRefused)
	}
	return v, nil
}

// GetGrant fetches a grant from the server (unverified: the caller checks
// its approvals, items.ValidGrant or ValidPending).
func (c *Client) GetGrant(ctx context.Context, id [16]byte) (proto.GrantView, error) {
	var v proto.GrantView
	err := c.do(ctx, func(s *session) error {
		var err error
		v, err = s.getGrant(id)
		return err
	})
	return v, err
}

// getVersion fetches and verifies version v of item (0: the current one).
func (s *session) getVersion(item [16]byte, v uint64) (items.Version, []byte, error) {
	return s.getVersionWith(item, v, nil, s.c)
}

func (s *session) getVersionWith(item [16]byte, v uint64, extra map[[32]byte]identity.Public, c *Client) (items.Version, []byte, error) {
	b, err := s.call(proto.TypeGetVersion, proto.GetVersion{ItemID: item, V: v}.Marshal())
	if err != nil {
		if se := (*ServerError)(nil); !errors.As(err, &se) && !errors.Is(err, ErrLocked) {
			err = fmt.Errorf("%w: %w", errTransient, err)
		}
		return items.Version{}, nil, err
	}
	vr, err := proto.UnmarshalVersionResp(b)
	if err != nil {
		return items.Version{}, nil, err
	}
	ver, err := c.verifyVersionWith(vr.Signed, extra)
	if err != nil {
		return items.Version{}, nil, err
	}
	if ver.ItemID != item || v != 0 && ver.V != v {
		return items.Version{}, nil, fmt.Errorf("%w: the server returned another version", ErrRefused)
	}
	// The fetch is checked against the chain (P6-6): the server named the
	// version's record. The server shows its author the record whatever
	// its scopes (canRead), so an author's receipt has no scope to leave.
	scope := ver.Scope
	if ver.Author == c.cfg.Keys.KeyID() {
		scope = ""
	}
	c.addReceipt(Receipt{Index: vr.Chain, Kind: chain.KindVersion, Digest: sha256.Sum256(vr.Signed), Item: ver.ItemID, V: ver.V,
		Made: c.Now().Unix(), Scope: scope})
	return ver, vr.Signed, nil
}

// Version fetches and verifies the current version of an item.
func (c *Client) Version(ctx context.Context, item [16]byte) (items.Version, error) {
	var ver items.Version
	err := c.do(ctx, func(s *session) error {
		var err error
		ver, _, err = s.getVersion(item, 0)
		return err
	})
	return ver, err
}

// scopeAdmins is the public identities of a scope's admins on st
// (teamlog.State.ScopeAdmins: its scope admins and the team admins), the
// share holders of a new version.
func scopeAdmins(st *teamlog.State, scope string) ([]identity.Public, error) {
	if _, ok := st.Scopes[scope]; !ok {
		return nil, fmt.Errorf("%w: no scope %q", ErrNotFound, scope)
	}
	var out []identity.Public
	for _, id := range st.ScopeAdmins(scope) {
		out = append(out, st.Members[id].Public)
	}
	return out, nil
}

// IsAdminOf reports whether id administers scope on st.
func IsAdminOf(st *teamlog.State, id [32]byte, scope string) bool {
	return st != nil && (st.TeamAdmins[id] || st.Scopes[scope][id])
}

// ContentSource hands the content to use, as the agent's request secret
// does (fn must not keep it).
type ContentSource func(use func(content []byte) error) error

// PutVersion writes a team item: a new one (item nil) in scope, or the
// next version of *item (baseV, if non-zero, must be its current version,
// else ErrConflict). tier 0 keeps the item's tier. The author is an admin
// of the scope, or holds a use+edit grant for the current version. If the
// scope's admin set changed meanwhile, the client brings its state up to
// date and rebuilds the version (N10, bounded). Two writers of the same
// version: the server accepts one, the other gets ErrConflict.
func (c *Client) PutVersion(ctx context.Context, scope, name string, tier items.Tier, content ContentSource,
	item *[16]byte, baseV uint64) (id [16]byte, v uint64, err error) {
	if !validName(name) {
		return id, 0, errors.New("team: invalid item name")
	}
	newItem := item == nil
	if newItem {
		rand.Read(id[:])
	} else {
		id = *item
	}
	for attempt := 0; ; attempt++ {
		v, err = c.putOnce(ctx, scope, name, tier, content, id, newItem, baseV)
		if !isCode(err, proto.CodeAdminSetChanged) || attempt >= maxRetries {
			return id, v, err
		}
		if err := c.refresh(ctx); err != nil {
			return id, 0, err
		}
	}
}

func (c *Client) putOnce(ctx context.Context, scope, name string, tier items.Tier, content ContentSource,
	id [16]byte, newItem bool, baseV uint64) (v uint64, err error) {
	st := c.State()
	if st == nil {
		return 0, ErrNoHead
	}
	me := c.cfg.Keys.KeyID()
	err = c.do(ctx, func(s *session) error {
		var prev *items.Version
		if newItem {
			v = 1
			if !IsAdminOf(st, me, scope) {
				return fmt.Errorf("%w: only an admin of scope %q can create items in it", ErrNotAdmin, scope)
			}
		} else {
			p, _, err := s.getVersion(id, 0)
			if err != nil {
				return err
			}
			if baseV != 0 && p.V != baseV {
				return fmt.Errorf("%w: the current version is %d, not %d", ErrConflict, p.V, baseV)
			}
			// An edit given a scope (the one its prompt showed) writes
			// only under that scope: what was consented to is written.
			if scope != "" && p.Scope != scope {
				return fmt.Errorf("%w: the item's scope is %q, not %q", ErrConflict, p.Scope, scope)
			}
			prev, v, scope = &p, p.V+1, p.Scope
			if tier == 0 {
				tier = p.Tier
			}
		}
		admins, err := scopeAdmins(st, scope)
		if err != nil {
			return err
		}
		// The share set is K-of-N with the scope's policy k on the verified
		// state; a server whose state differs answers AdminSetChanged.
		k := st.Policy(scope, uint8(tier)).K
		var edit [16]byte
		if prev != nil && !IsAdminOf(st, me, scope) {
			found := false
			for _, g := range c.cfg.Cache.List() {
				if g.ItemID == id && g.V == prev.V && g.Rights == items.RightsEdit {
					edit, found = g.GrantID, true
				}
			}
			if !found {
				return fmt.Errorf("%w: editing needs a use+edit grant for version %d", ErrNoGrant, prev.V)
			}
		}
		var req proto.PutVersion
		err = content(func(secret []byte) error {
			plain := EncodeContent(name, secret)
			defer secmem.Wipe(plain)
			return c.cfg.Keys.With(func(author *identity.Identity) error {
				b, err := items.NewVersion(c.cfg.TeamID, id, scope, v, tier, plain, k, admins, author)
				if err != nil {
					return err
				}
				req = proto.PutVersion{Version: b.Signed.Marshal(), Def: b.Def.Marshal(), W: b.Version.W, EditGrant: edit}
				for _, s := range b.Shares {
					req.Shares = append(req.Shares, s.Marshal())
				}
				return nil
			})
		})
		defer secmem.Wipe(req.W)
		if err != nil {
			return err
		}
		resp, err := s.call(proto.TypePutVersion, req.Marshal())
		if err != nil {
			return err
		}
		_, err = proto.UnmarshalIndex(resp) // the version's chain record (P6-6)
		return err
	})
	if err == nil {
		c.mu.Lock()
		c.noteNameLocked(id, name)
		c.mu.Unlock()
	}
	return v, err
}

// Opened is a used team item.
type Opened struct {
	ItemID  [16]byte
	GrantID [16]byte
	V       uint64
	Scope   string
	Name    string
	Secret  []byte   // the caller wipes it
	Fetched bool     // W was fetched from the server for this use
	Cached  bool     // the grant's parts were cached by this use (persist them)
	Group   [16]byte // the group of a group grant (zero: a personal grant)
}

// Use opens a team item through a grant this member holds (spec §6.4): one
// valid by the wall clock now, checked again with items.ValidGrant on the
// verified state. A grant with cached parts opens offline; otherwise W is
// fetched from the server (which counts the use), and for a grant of more
// than one use the parts are then cached until NotAfter. A one-use grant
// fetches W each time and keeps nothing, so its second use is refused.
//
// A grant covers one version. When the last ListItems showed a newer
// current version than the grant's, the use is refused with ErrNewVersion
// before anything is opened or fetched: the old version's content (a
// password since changed, say) is never served as if it were current, and
// the member is told to request access again. Without a ListItems (no
// network, say) only the grant's own version is known, and it opens.
//
// When the server refuses the picked grant for good (spent, revoked or
// ended), that grant is dropped and the member's next grant for the item
// is tried, but never one of an older version than the dropped grant's
// (final review, T12 m-1): the member has just held a grant for that
// version, so an older one would serve old content as if it were current.
// With none left, the last refusal is returned.
func (c *Client) Use(ctx context.Context, item [16]byte) (*Opened, error) {
	var dropped error
	var minV uint64
	// Each round that goes on drops one grant from the cache: at most one
	// round per grant held, and one more.
	refreshed := false
	for n := len(c.cfg.Cache.List()); ; n-- {
		var v uint64
		out, gone, err := c.useGrant(ctx, item, minV, &v, &refreshed)
		switch {
		case err == nil:
			return out, nil
		case gone && n > 0:
			// The server refused that grant for good (spent, revoked or
			// ended) and it left the cache: try this member's next grant
			// for the item, of the same version or a newer one.
			dropped, minV = err, max(minV, v)
		case dropped != nil && errors.Is(err, ErrNoGrant):
			return nil, dropped // no grant left: say why the last one went
		default:
			return nil, err
		}
	}
}

// useGrant is one attempt of Use with the grant it picks among those of
// version minV or later; it sets *picked to the picked grant's version.
// gone reports that the server refused that grant for good and it was
// dropped from the cache. A group key refusal a lagging state could
// explain (stateLag) refreshes the state once per Use (*refreshed) and
// picks again on the new state, before any W is fetched (follow-up D2).
func (c *Client) useGrant(ctx context.Context, item [16]byte, minV uint64, picked *uint64, refreshed *bool) (*Opened, bool, error) {
	st := c.State()
	if st == nil {
		return nil, false, ErrNoHead
	}
	now := c.Now()
	var pick *Grant
	var lastErr error = ErrNoGrant
	for _, g := range c.cfg.Cache.List() {
		if g.ItemID != item || g.V < minV {
			continue
		}
		if now.Unix() >= g.NotAfter {
			c.cfg.Cache.Remove(g.GrantID)
			lastErr = fmt.Errorf("%w: the grant ended at %s", ErrExpired, time.Unix(g.NotAfter, 0).UTC().Format(time.RFC3339))
			continue
		}
		if now.Unix() < approvalNotBefore(g) {
			lastErr = fmt.Errorf("%w: the grant starts at %s", ErrNoGrant, time.Unix(approvalNotBefore(g), 0).UTC().Format(time.RFC3339))
			continue
		}
		if err := c.grantValid(st, g, now); err != nil {
			lastErr = err
			if errors.Is(err, ErrPending) {
				lastErr = fmt.Errorf("%w; the policy now needs more approvals than this grant has: re-request access (`coffer team request`)", err)
			}
			continue
		}
		if pick == nil || g.V > pick.V || g.V == pick.V && c.cfg.Cache.Cached(g.GrantID) {
			g := g
			pick = &g
		}
	}
	if pick == nil {
		return nil, false, lastErr
	}
	*picked = pick.V
	c.mu.Lock()
	cur, listed := c.items[item]
	c.mu.Unlock()
	if listed && cur.V > pick.V {
		return nil, false, fmt.Errorf("%w: version %d is current, your grant covers version %d only; re-request access "+
			"to the current version (`coffer team request`)", ErrNewVersion, cur.V, pick.V)
	}
	ver, grant, err := c.validGrant(st, *pick, now)
	if err != nil {
		return nil, false, err
	}
	out := &Opened{ItemID: item, GrantID: pick.GrantID, V: pick.V, Scope: ver.Scope, Group: pick.Group}
	var plain []byte
	defer func() { secmem.Wipe(plain) }()
	ok, err := c.cfg.Cache.withParts(pick.GrantID, func(a, sealedW []byte) error {
		return c.cfg.Keys.With(func(id *identity.Identity) error {
			w, err := id.Open(proto.InfoW, sealedW)
			if err != nil {
				return err
			}
			defer secmem.Wipe(w)
			plain, err = items.OpenVersion(ver, a, w)
			return err
		})
	})
	if err != nil {
		return nil, false, c.corrupt(ctx, ver, grant, err, nil)
	}
	if !ok {
		// The shares are checked first, against the version's commitment
		// (P6-15), so a bad set of shares costs no use: a_v is rebuilt and
		// wiped at once, before the W fetch (wipe before I/O; M-1 for a
		// group grant, whose wrap is fetched and opened now too, P3-12;
		// F17 for a personal one), and rebuilt after it inside the key
		// store.
		var a []byte
		var gop *groupOpen
		var blame *groupBlame
		wipeA := wipeSeed
		if pick.Group == ([16]byte{}) {
			err := c.cfg.Keys.With(func(id *identity.Identity) error {
				chk, err := items.GrantKey(ver, grant, id)
				wipeA(chk) // only a check: nothing is held across the W fetch
				return err
			})
			if err != nil {
				return nil, false, c.corrupt(ctx, ver, grant, err, nil)
			}
		} else {
			if gop, blame, err = c.groupGrantKey(ctx, st, ver, grant); err != nil {
				c.sendReportsNow(ctx)
				after, lag := stateLag(err)
				switch {
				case lag && *refreshed:
					return nil, false, after
				case lag:
					*refreshed = true
					if rerr := c.refreshForLag(ctx, err); rerr != nil {
						return nil, false, rerr
					}
					return c.useGrant(ctx, item, minV, picked, refreshed)
				}
				return nil, false, err
			}
		}
		var sealed []byte
		err := c.do(ctx, func(s *session) error {
			b, err := s.call(proto.TypeFetchW, proto.GrantID{ID: pick.GrantID}.Marshal())
			if err != nil {
				return err
			}
			sl, err := proto.UnmarshalSealed(b)
			if err != nil {
				return err
			}
			if sl.N != pick.V {
				return fmt.Errorf("%w: W for another version", ErrRefused)
			}
			sealed = sl.Sealed
			return nil
		})
		if err != nil {
			if errors.Is(err, ErrRevoked) || errors.Is(err, ErrExpired) || errors.Is(err, ErrExhausted) || errors.Is(err, ErrNewVersion) {
				c.cfg.Cache.Remove(pick.GrantID)
			}
			if errors.Is(err, ErrNewVersion) {
				err = fmt.Errorf("%w; re-request access to the current version (`coffer team request`)", err)
			}
			// A newer version ends every grant of this one: no retry.
			return nil, !errors.Is(err, ErrNewVersion) && (errors.Is(err, ErrRevoked) || errors.Is(err, ErrExpired) ||
				errors.Is(err, ErrExhausted)), err
		}
		out.Fetched = true
		err = c.cfg.Keys.With(func(id *identity.Identity) error {
			var err error
			if gop != nil {
				a, err = gop.open(id)
			} else {
				a, err = items.GrantKey(ver, grant, id)
			}
			if err != nil {
				return err
			}
			w, err := id.Open(proto.InfoW, sealed)
			if err != nil {
				return err
			}
			defer secmem.Wipe(w)
			plain, err = items.OpenVersion(ver, a, w)
			return err
		})
		if err != nil {
			wipeA(a)
			return nil, false, c.corrupt(ctx, ver, grant, err, blame)
		}
		if pick.Cacheable() {
			out.Cached = c.cfg.Cache.setParts(pick.GrantID, a, sealed)
		} else {
			wipeA(a)
		}
	}
	name, secret, err := DecodeContent(plain)
	if err != nil {
		return nil, false, err
	}
	out.Name, out.Secret = name, slices.Clone(secret)
	c.mu.Lock()
	c.noteNameLocked(item, name)
	c.mu.Unlock()
	if c.life.Err() != nil {
		secmem.Wipe(out.Secret)
		return nil, false, ErrLocked
	}
	return out, false, nil
}

// corrupt maps an open failure of grant on ver: ErrSharesCorrupt (the
// shares combine into a wrong a_v, P2-17) becomes an error naming the
// share epoch and everyone whose bytes went into the combination, as
// possible sources: who made the epoch's shares (for epoch 0 the
// version's author, for a later epoch every sender the server froze for
// it: GetGrant's Senders, the server's own metadata, fetched outside any
// key or cache lock), and the grant's approvers, each of whom sealed a
// share to the grantee (P2-20: one bad share gives the same failure).
// Signatures attribute the bytes, not the fault, so all of them are named
// and none is blamed (final review, T8 m-1). For a group grant opened
// through re-wraps, the re-wrappers are named too, each of whom moved the
// shares to the newer group key (T7-3), and for any group grant the
// generator of the group key the shares were opened with (T8-3). Any other
// error is returned as it is.
func (c *Client) corrupt(ctx context.Context, ver items.Version, grant items.Grant, err error, blame *groupBlame) error {
	if !errors.Is(err, ErrSharesCorrupt) || c.life.Err() != nil {
		return err
	}
	names := c.namesText
	var moved string
	if blame != nil {
		moved = blame.text(c)
	}
	var made string
	if grant.Epoch == 0 {
		made = "written by " + names([][32]byte{ver.Author}) + " with the version"
	} else if view, verr := c.GetGrant(ctx, grant.ID); verr != nil || len(view.Senders) == 0 {
		made = "re-shared by senders the server no longer names"
	} else {
		made = "re-shared from the sub-shares of " + names(view.Senders) + " (the senders the server froze)"
	}
	approvers := make([][32]byte, len(grant.Approvals))
	for i, a := range grant.Approvals {
		approvers[i] = a.Approver
	}
	return fmt.Errorf("%w: share epoch %d of version %d; possible sources: its shares, %s%s, or a share sealed to you by one of "+
		"the grant's approvers %s (the signatures show who sent which bytes, not which bytes were wrong); an admin must write a "+
		"fresh version from the credential's source (`coffer team edit`, rotating the credential if needed)",
		ErrSharesCorrupt, grant.Epoch, ver.V, made, moved, names(approvers))
}

// groupBlame is who else made the bytes a group grant was opened with:
// the re-wrappers of its shares (if any) and the generator of the group
// key at that re-key count.
type groupBlame struct {
	st         *teamlog.State // the state the names were checked on
	rekey      uint32
	rewrappers [][32]byte
	generator  [32]byte
}

func (b *groupBlame) text(c *Client) string {
	if len(b.rewrappers) > 0 {
		return fmt.Sprintf(", a share re-wrapped to the group key at rekey %d by %s (the key made by %s)",
			b.rekey, c.namesIn(b.st, b.rewrappers), c.namesIn(b.st, [][32]byte{b.generator}))
	}
	return fmt.Sprintf(", the group key at rekey %d made by %s", b.rekey, c.namesIn(b.st, [][32]byte{b.generator}))
}

// namesText quotes the directory names of ids, sorted and joined with
// commas and a final "and" (each id once).
func (c *Client) namesText(ids [][32]byte) string {
	seen := make(map[[32]byte]bool, len(ids))
	var q []string
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			q = append(q, fmt.Sprintf("%q", c.MemberName(id)))
		}
	}
	slices.Sort(q)
	if len(q) < 2 {
		return strings.Join(q, "")
	}
	return strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1]
}

// approvalNotBefore is the grant's NotBefore (its approvals agree on it):
// the first approval's; 0 if it does not decode.
func approvalNotBefore(g Grant) int64 {
	if len(g.Approvals) == 0 {
		return 0
	}
	app, _, err := decodeApproval(g.Approvals[0])
	if err != nil {
		return 0
	}
	return app.NotBefore
}

// ---- requests and grants ----

// Request asks the scope's admins for access to item for want (spec §6.4),
// for this member (the zero group) or for group, a group this member is in
// (P3-6). A reason is encrypted to the admins who may approve (the scope's
// admins and the team admins on the verified state now; R40a): the server
// cannot read it.
func (c *Client) Request(ctx context.Context, item, group [16]byte, want time.Duration, reason string) ([16]byte, error) {
	var rid [16]byte
	rand.Read(rid[:])
	if _, _, err := items.SealReason(reason, nil, nil); err != nil { // the reason's text, before any I/O
		return rid, err
	}
	if want <= 0 {
		return rid, fmt.Errorf("%w: request fields", items.ErrMalformed)
	}
	return rid, c.do(ctx, func(s *session) error {
		req := items.Request{RequestID: rid, ItemID: item, Group: group, Want: want}
		st := c.State() // one snapshot for the group check and the reason's recipients
		if group != ([16]byte{}) && (st == nil || !st.InGroup(group, c.cfg.Keys.KeyID())) {
			return fmt.Errorf("%w: group %x", items.ErrNotInGroup, group)
		}
		var envs []items.Envelope
		if reason != "" {
			ver, _, err := s.getVersion(item, 0)
			if err != nil {
				return err
			}
			if envs, err = items.SealRequestReason(st, c.cfg.TeamID, ver.Scope, c.cfg.Keys.KeyID(), &req, reason); err != nil {
				return err
			}
		}
		var sr wire.Signed
		err := c.cfg.Keys.With(func(id *identity.Identity) error {
			var err error
			sr, err = items.NewRequest(id, req)
			return err
		})
		if err != nil {
			return err
		}
		_, err = s.call(proto.TypePostRequest, proto.Reasoned{Signed: sr.Marshal(), Envelopes: envs}.Marshal())
		return err
	})
}

// ReasonUnreadable is shown for a reason that does not open: no envelope
// for this member, or a swapped or forged one (R40a).
const ReasonUnreadable = "(reason unreadable)"

// openReason opens a reason for this member; "" for none.
func (c *Client) openReason(rctx, reasonC []byte, envs []items.Envelope) (string, error) {
	return items.OpenReason(c.cfg.Keys.Open, c.cfg.Keys.KeyID(), rctx, reasonC, envs)
}

// GrantReason is the approval reasons of a held grant, each opened with
// this member's envelope of it and joined with "; ": ReasonUnreadable for
// one that does not open, nothing for an approval without a reason.
func (c *Client) GrantReason(g Grant) string {
	if len(g.Approvals) == 0 {
		return ReasonUnreadable
	}
	var out []string
	for i, b := range g.Approvals {
		r := c.approvalReason(b, g.Envelopes, i)
		if r != "" {
			out = append(out, r)
		}
	}
	return strings.Join(out, "; ")
}

// approvalReason opens the reason of approval b, the i-th of a grant, with
// envs[i] (this member's envelope list for it).
func (c *Client) approvalReason(b []byte, envs [][]byte, i int) string {
	app, _, err := decodeApproval(b)
	if err != nil {
		return ReasonUnreadable
	}
	var eb []byte
	if i < len(envs) {
		eb = envs[i]
	}
	d := wire.NewDec(eb, items.MaxEnvelopesSize)
	list := items.DecodeEnvelopes(d, 1)
	if len(eb) > 0 && d.Done() != nil {
		return ReasonUnreadable
	}
	r, err := c.openReason(app.ReasonContext(), app.ReasonC, list)
	if err != nil {
		return ReasonUnreadable
	}
	return r
}

// PendingRequest is an access request an admin is deciding, with the
// version it would grant.
type PendingRequest struct {
	Signed      []byte
	Request     items.Request
	Requester   identity.Public
	Name        string // the requester's directory name
	Fingerprint string
	Version     items.Version
	// Share is this admin's share record of Version, with its def, as
	// GetShare served it and PrepareApprove verified it.
	Share proto.MyShare
	// Reason is the request's reason, opened with this admin's envelope
	// (R40a): "" for none, ReasonUnreadable if it does not open.
	Reason string
	// Pending is the pending grant on this request that this admin's
	// approval would join, verified (items.ValidPending on the verified
	// state, bound to Share's def): nil when there is none, and when the
	// server's pending grant is of another share epoch or past its window
	// (the approval then starts the grant afresh, PF-10).
	Pending *items.Grant
	// pending is Pending's signed approvals (BuildApproval checks its own
	// with them).
	pending []wire.Signed
	// Group and GroupKey are set for a request for a group (P3-6): the
	// group on the verified state, and its latest complete key, checked
	// with groupkey.VerifyKey and at the group's current re-key count
	// (GroupKey). The approval seals this admin's share to that key
	// (items.ApproveGroup).
	Group    *teamlog.Group
	GroupKey *groupkey.Key
}

// pendingSummaries lists the server's pending grants of the scopes this
// admin administers (PendingGrants op; unverified summaries).
func (s *session) pendingSummaries() ([]proto.PendingGrant, error) {
	b, err := s.call(proto.TypePendingGrants, nil)
	if err != nil {
		return nil, err
	}
	l, err := proto.UnmarshalPendingGrants(b)
	if err != nil {
		return nil, err
	}
	return l.Grants, nil
}

// PendingGrants lists the pending grants of the scopes this admin
// administers, each verified on the verified state: its approvals pass
// items.ValidPending for their version (fetched and verified) and bind to
// this admin's current share def of it (items.CheckGrantDef), and it still
// needs approvals. A grant that fails, or is of an older share epoch
// (dropped by the server, PF-10), is left out. Nothing from the server's
// summaries is shown: only the verified approvals. A grant this admin
// approved already is listed with Mine set (it waits for another admin;
// PrepareApprove and PrepareJoin refuse it). A grant on a stuck tier is
// listed too (PrepareApprove and PrepareJoin refuse it, ErrStuck).
func (c *Client) PendingGrants(ctx context.Context) ([]PendingGrant, error) {
	if c.State() == nil {
		return nil, ErrNoHead
	}
	me := c.cfg.Keys.KeyID()
	var out []PendingGrant
	err := c.do(ctx, func(s *session) error {
		sums, err := s.pendingSummaries()
		if err != nil {
			return err
		}
		type held struct {
			pr  PendingRequest
			err error
		}
		vers := map[[24]byte]held{}
		for _, p := range sums {
			if c.life.Err() != nil {
				return ErrLocked
			}
			view, err := s.getGrant(p.ID)
			if fatalIO(err) {
				return err
			}
			if err != nil || len(view.Approvals) == 0 {
				continue
			}
			app, _, err := decodeApproval(view.Approvals[0].Signed)
			if err != nil {
				continue
			}
			// A pending group grant PrepareJoin would refuse is not
			// listed: this admin is in the group (P3-6), or the grant is at
			// another re-key count than the group's (stale, P3-10).
			if app.Group != ([16]byte{}) {
				grp, ok := c.State().Group(app.Group)
				if !ok || app.GroupRekey != grp.Rekey || c.refuseInGroup(app.Group) != nil {
					continue
				}
			}
			k := verKey(app.ItemID, app.V)
			h, ok := vers[k]
			if !ok {
				h.err = s.prepareVersion(&h.pr, app.ItemID, app.V, false)
				if fatalIO(h.err) {
					return h.err
				}
				vers[k] = h
			}
			if h.err != nil {
				continue
			}
			pr := h.pr
			pr.Request = items.Request{RequestID: app.RequestID, ItemID: app.ItemID, Requester: app.Grantee, Group: app.Group}
			if err := c.checkGrantPending(&pr, view); err == nil && pr.Pending != nil {
				out = append(out, PendingGrant{Grant: *pr.Pending, Mine: approvedBy(pr.Pending, me)})
			}
		}
		return nil
	})
	return out, err
}

// PendingGrant is a verified pending grant (PendingGrants). Mine: this
// admin is one of its approvers, so it cannot join it; another admin must.
type PendingGrant struct {
	items.Grant
	Mine bool
}

// approvedBy reports whether id is an approver of g.
func approvedBy(g *items.Grant, id [32]byte) bool {
	return slices.ContainsFunc(g.Approvals, func(a items.Approval) bool { return a.Approver == id })
}

// refuseMine refuses, before any prompt, an approval of a pending grant
// this admin has approved already (ValidPending would refuse it with
// ErrDuplicateApprover after the prompt).
func (c *Client) refuseMine(pr *PendingRequest) error {
	if pr.Pending != nil && approvedBy(pr.Pending, c.cfg.Keys.KeyID()) {
		return fmt.Errorf("%w: you have approved this grant already (%d of %d approvals); another admin must approve it",
			ErrDuplicateApprover, len(pr.Pending.Approvals), pr.Pending.Need)
	}
	return nil
}

// fatalIO reports whether err ends a session: the connection failed or
// the client was locked (a refusal or a bad answer only skips the item).
func fatalIO(err error) bool {
	return errors.Is(err, errTransient) || errors.Is(err, ErrLocked)
}

// prepareVersion fetches and verifies version v of item (0: the current
// one) and this admin's share record of it into pr, after checking that
// this member administers the item's scope and, when approving, that the
// tier takes new approvals (items.CheckApprovable: ErrStuck before any
// presence prompt).
func (s *session) prepareVersion(pr *PendingRequest, item [16]byte, v uint64, approving bool) error {
	ver, signed, err := s.getVersion(item, v)
	if err != nil {
		return err
	}
	st := s.c.State()
	if !IsAdminOf(st, s.c.cfg.Keys.KeyID(), ver.Scope) {
		return fmt.Errorf("%w: not an admin of scope %q", ErrNotAdmin, ver.Scope)
	}
	if approving {
		if err := items.CheckApprovable(st, ver.Scope, ver.Tier); err != nil {
			return err
		}
	}
	share, err := s.getShare(ver, signed)
	if err != nil {
		return err
	}
	pr.Version, pr.Share = ver, share
	return nil
}

// PrepareJoin prepares this admin's approval of a pending grant whose
// request is not in its inbox (it was dropped, or arrived elsewhere):
// requestID is the RequestID of one of PendingGrants. It is built from the
// server's copy of the member's signed request (GetGrant), checked as an
// inbox request is: items.VerifyRequest on the verified state, the
// request's RequestID, ItemID and requester the grant's (Requester ==
// Grantee) and the grant's id GrantIDFor them; the reason is opened with
// this admin's envelope. The pending grant is checked as PrepareApprove
// checks it (checkGrantPending). A request with no pending grant on it, or one
// the server no longer holds, is ErrNotFound: approve it from the inbox.
func (c *Client) PrepareJoin(ctx context.Context, requestID [16]byte) (PendingRequest, error) {
	var pr PendingRequest
	err := c.do(ctx, func(s *session) error {
		sums, err := s.pendingSummaries()
		if err != nil {
			return err
		}
		i := slices.IndexFunc(sums, func(p proto.PendingGrant) bool { return p.RequestID == requestID })
		if i < 0 {
			return fmt.Errorf("%w: no pending grant answers request %x", ErrNotFound, requestID[:8])
		}
		view, err := s.getGrant(sums[i].ID)
		if err != nil {
			return err
		}
		if len(view.Request.Signed) == 0 {
			return fmt.Errorf("%w: the server no longer holds request %x", ErrNotFound, requestID[:8])
		}
		if pr, err = c.DecodeRequest(view.Request.Marshal()); err != nil {
			return err
		}
		if pr.Request.RequestID != requestID {
			return fmt.Errorf("%w: the server returned another request", ErrRefused)
		}
		if pr.Request.Requester == c.cfg.Keys.KeyID() {
			return ErrSelfApproval
		}
		if err := c.refuseInGroup(pr.Request.Group); err != nil {
			return err
		}
		// The version the grant is on: the approvals name it, and the
		// grant id binds it to this request (checkGrantPending).
		app, _, err := decodeApproval(view.Approvals[0].Signed)
		if err != nil {
			return err
		}
		if app.ItemID != pr.Request.ItemID || app.Grantee != pr.Request.Requester || app.Group != pr.Request.Group ||
			view.ID != items.GrantIDFor(c.cfg.TeamID, pr.Request.RequestID, pr.Request.ItemID, pr.Request.Requester, app.V) {
			return fmt.Errorf("%w: the pending grant does not answer this request", ErrRefused)
		}
		if err := s.prepareVersion(&pr, pr.Request.ItemID, app.V, true); err != nil {
			return err
		}
		if err := s.prepareGroup(&pr); err != nil {
			return err
		}
		if err := c.checkGrantPending(&pr, view); err != nil {
			return err
		}
		if err := c.refuseMine(&pr); err != nil {
			return err
		}
		if pr.Pending == nil {
			return fmt.Errorf("%w: the pending grant on request %x ended (its epoch or window passed); "+
				"approve the request from the inbox", ErrNotFound, requestID[:8])
		}
		return nil
	})
	return pr, err
}

// pendingOf fetches the grant that would answer pr's request on
// pr.Version (GrantIDFor, P2-10) and checks it into pr (checkGrantPending). No
// grant on the server leaves pr.Pending nil.
func (s *session) pendingOf(pr *PendingRequest) error {
	id := items.GrantIDFor(s.c.cfg.TeamID, pr.Request.RequestID, pr.Request.ItemID, pr.Request.Requester, pr.Version.V)
	view, err := s.getGrant(id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.c.checkGrantPending(pr, view)
}

// checkGrantPending checks view, the server's grant on pr's request, against
// pr (its request, Version and Share, verified before) on the verified
// state, CPU only, and sets pr.Pending if this admin's approval would join
// it:
//
//   - the view is the grant GrantIDFor(team, request, item, requester,
//     Version.V), and every approval in it names that grant;
//   - a complete grant is refused: the request is answered already;
//   - a pending grant of another share epoch than Share's (superseded by a
//     re-share, PF-10) or past its window is treated as absent: an approval
//     then starts the grant afresh, as the server does;
//   - otherwise its approvals must pass items.ValidPending on the verified
//     state, bind to Share's def (items.CheckGrantDef) and be for the
//     request's requester, request and item.
func (c *Client) checkGrantPending(pr *PendingRequest, view proto.GrantView) error {
	req := pr.Request
	id := items.GrantIDFor(c.cfg.TeamID, req.RequestID, req.ItemID, req.Requester, pr.Version.V)
	if view.ID != id || len(view.Approvals) == 0 {
		return fmt.Errorf("%w: the server returned another grant", ErrRefused)
	}
	sas := make([]wire.Signed, len(view.Approvals))
	stale := false
	for i, r := range view.Approvals {
		app, sa, err := decodeApproval(r.Signed)
		if err != nil {
			return fmt.Errorf("%w: an approval of the grant does not decode: %v", ErrRefused, err)
		}
		if app.GrantID != id {
			return fmt.Errorf("%w: the grant holds an approval of another grant", ErrRefused)
		}
		stale = stale || app.Epoch != pr.Share.Epoch
		sas[i] = sa
	}
	if view.Complete {
		return fmt.Errorf("%w: the request is granted already (%d approvals)", ErrRefused, len(sas))
	}
	if stale {
		return nil
	}
	g, err := items.ValidPending(c.State(), pr.Version, sas, c.Now())
	if errors.Is(err, items.ErrExpired) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("the pending grant on this request does not verify: %w", err)
	}
	def, err := items.UnmarshalShareDef(pr.Share.Def)
	if err != nil {
		return err
	}
	if err := items.CheckGrantDef(pr.Version, def, g); err != nil {
		return err
	}
	if g.Grantee != req.Requester || g.RequestID != req.RequestID || g.ItemID != req.ItemID || g.Group != req.Group {
		return fmt.Errorf("%w: the pending grant does not answer this request", ErrRefused)
	}
	// A pending group grant at a stale re-key count, or sealed to another
	// key than the group's current one, cannot be joined (P3-10): the
	// server drops it, and approving starts it afresh.
	if k := pr.GroupKey; k != nil && (g.GroupRekey != k.Rekey || g.GroupKeyHash != k.Hash()) {
		return fmt.Errorf("%w: the pending grant was approved at rekey %d of the group, its current key is at rekey %d",
			ErrGroupChanged, g.GroupRekey, k.Rekey)
	}
	if len(g.Approvals) >= g.Need {
		return fmt.Errorf("%w: the request is granted already (%d of %d approvals)", ErrRefused, len(g.Approvals), g.Need)
	}
	pr.Pending, pr.pending = &g, sas
	return nil
}

// DecodeRequest checks a request from the inbox (a Reasoned: the signed
// request and this admin's envelope) on the verified state, and opens its
// reason (no I/O). Signed is b, the inbox entry.
func (c *Client) DecodeRequest(b []byte) (PendingRequest, error) {
	rs, err := proto.UnmarshalReasoned(b, proto.MaxBodyPostRequest, 1)
	if err != nil {
		return PendingRequest{}, err
	}
	sr, err := wire.UnmarshalSigned(rs.Signed)
	if err != nil {
		return PendingRequest{}, err
	}
	st := c.State()
	if st == nil {
		return PendingRequest{}, ErrNoHead
	}
	req, err := items.VerifyRequest(st, sr)
	if err != nil {
		return PendingRequest{}, err
	}
	m := st.Members[req.Requester]
	reason, err := c.openReason(req.ReasonContext(c.cfg.TeamID), req.ReasonC, rs.Envelopes)
	if err != nil {
		reason = ReasonUnreadable
	}
	return PendingRequest{Signed: b, Request: req, Requester: m.Public, Name: m.Name,
		Fingerprint: identity.Fingerprint(c.cfg.TeamID, m.Public), Reason: reason}, nil
}

// PrepareApprove fetches and verifies the version a request would be
// granted on (the current one) and this admin's share record of it
// (GetShare: the current complete epoch), and checks what this admin can
// check before its presence prompt: it is an admin of the item's scope,
// and not the requester. It also fetches the grant this request would
// make (GetGrant of GrantIDFor the request, P2-10): a pending one at this
// epoch is verified into pr.Pending (checkGrantPending), and one already
// complete is refused.
//
// For a request for a group (P3-6) it refuses, before any prompt: an
// approver in the group (items.ErrApproverInGroup, before any I/O); too
// few admins of the scope outside the group (items.CheckGroupApprovable
// with need = max(policy k, the served def's K), PF3-6); and a requester
// outside the group (items.ErrNotInGroup: DecodeRequest's VerifyRequest
// refuses that first, before any I/O). It fills pr.Group and pr.GroupKey
// (GroupKey: the latest complete key, at the group's current rekey). A key
// whose generator this state does not have in the group may be by a newer
// member: the state is refreshed and the request prepared once more, and
// the key refused if that persists (as GroupKey).
func (c *Client) PrepareApprove(ctx context.Context, b []byte) (PendingRequest, error) {
	pr, err := c.DecodeRequest(b)
	if err != nil {
		return pr, err
	}
	if pr.Request.Requester == c.cfg.Keys.KeyID() {
		return pr, ErrSelfApproval
	}
	if err := c.refuseInGroup(pr.Request.Group); err != nil {
		return pr, err
	}
	decoded := pr
	prepare := func() error {
		pr = decoded
		return c.do(ctx, func(s *session) error {
			if err := s.prepareVersion(&pr, pr.Request.ItemID, 0, true); err != nil {
				return err
			}
			if err := s.prepareGroup(&pr); err != nil {
				return err
			}
			if err := s.pendingOf(&pr); err != nil {
				return err
			}
			return c.refuseMine(&pr)
		})
	}
	// The group key may be by a member this state does not have yet
	// (checkNonMemberKey): refresh the state and prepare once more; what
	// persists is refused. prepare reads the state itself.
	err = c.lagOnce(ctx, func(*teamlog.State) error { return prepare() })
	return pr, err
}

// getShare fetches this member's share record of ver (whose signed bytes
// are signed) and verifies it: a def of ver (team, item, V and its
// VersionHash) and a record of that def for this member, signed by the
// version's author for epoch 0 or by this member for a later epoch.
func (s *session) getShare(ver items.Version, signed []byte) (proto.MyShare, error) {
	b, err := s.call(proto.TypeGetShare, proto.GetVersion{ItemID: ver.ItemID, V: ver.V}.Marshal())
	if err != nil {
		if se := (*ServerError)(nil); !errors.As(err, &se) && !errors.Is(err, ErrLocked) {
			err = fmt.Errorf("%w: %w", errTransient, err)
		}
		return proto.MyShare{}, err
	}
	ms, err := proto.UnmarshalMyShare(b)
	if err != nil {
		return proto.MyShare{}, err
	}
	if _, _, err := s.c.verifyShare(ver, signed, ms); err != nil {
		return proto.MyShare{}, err
	}
	return ms, nil
}

// verifyShare checks a MyShare against ver, whose signed bytes are signed
// (see getShare), and returns the decoded def and record.
func (c *Client) verifyShare(ver items.Version, signed []byte, ms proto.MyShare) (items.ShareDef, items.ShareRecord, error) {
	bad := func(what string) error { return fmt.Errorf("%w: the server's share record %s", ErrRefused, what) }
	sv, err := wire.UnmarshalSigned(signed)
	if err != nil {
		return items.ShareDef{}, items.ShareRecord{}, err
	}
	def, err := items.UnmarshalShareDef(ms.Def)
	if err != nil {
		return items.ShareDef{}, items.ShareRecord{}, err
	}
	if def.TeamID != c.cfg.TeamID || def.ItemID != ver.ItemID || def.V != ver.V || def.VersionHash != items.VersionHash(sv) || def.Epoch != ms.Epoch {
		return items.ShareDef{}, items.ShareRecord{}, bad("is for another version or epoch")
	}
	sr, err := wire.UnmarshalSigned(ms.Share)
	if err != nil {
		return items.ShareDef{}, items.ShareRecord{}, err
	}
	signer := ver.Author
	if ms.Epoch != 0 {
		signer = c.cfg.Keys.KeyID()
	}
	pub, _, ok := c.Member(signer)
	if !ok {
		return items.ShareDef{}, items.ShareRecord{}, bad("has a signer not in the log")
	}
	rec, err := items.VerifyShareRecord(c.cfg.TeamID, sr, def, pub.Sign, ver.Author)
	if err != nil {
		return items.ShareDef{}, items.ShareRecord{}, err
	}
	if rec.Holder != c.cfg.Keys.KeyID() {
		return items.ShareDef{}, items.ShareRecord{}, bad("is another holder's")
	}
	return def, rec, nil
}

// Approve grants a prepared request: it opens this admin's share, seals it
// to the requester, signs the approval for dur from now (at most the
// tier's ceiling), checks it with items.ValidGrant as the server will, and
// posts it. uses 1 makes a one-use grant.
func (c *Client) Approve(ctx context.Context, pr PendingRequest, dur time.Duration, uses uint32, rights uint8, reason string) (items.Approval, error) {
	app, ba, err := c.BuildApproval(pr, dur, uses, rights, reason)
	if err != nil {
		return app, err
	}
	return app, c.PostApproval(ctx, ba)
}

// BuiltApproval is a signed approval and the envelopes of its reason key.
type BuiltApproval struct {
	Signed    wire.Signed
	Envelopes []items.Envelope
}

// BuildApproval signs and checks an approval of pr (CPU only), so the
// agent can record it before it is sent (B3). uses 0 is unlimited until
// NotAfter (R33).
//
// It first refuses a stuck tier (items.CheckApprovable: ErrStuck, P2-7).
// For a group request (pr.GroupKey set by PrepareApprove or PrepareJoin)
// it checks the group again on the verified state now
// (checkGroupApproval) and seals the share to the group key
// (items.ApproveGroup).
// With pr.Pending set the approval joins that grant: it must be of the
// same share epoch as pr.Share (ErrEpochChanged), and uses and rights
// must be the pending grant's (ErrMismatch); its NotBefore is copied, and
// its NotAfter is held to NotBefore + the tier's ceiling (the grant runs
// to the earliest NotAfter, which is never later than that, so this
// changes no term of the grant). The approval is checked with
// items.ValidPending over the pending approvals and its own, and bound to
// pr.Share's def (items.CheckGrantDef). It returns this admin's approval.
func (c *Client) BuildApproval(pr PendingRequest, dur time.Duration, uses uint32, rights uint8, reason string) (items.Approval, BuiltApproval, error) {
	if pr.Request.Requester == c.cfg.Keys.KeyID() {
		return items.Approval{}, BuiltApproval{}, ErrSelfApproval
	}
	st := c.State()
	if err := items.CheckApprovable(st, pr.Version.Scope, pr.Version.Tier); err != nil {
		return items.Approval{}, BuiltApproval{}, err
	}
	def, err := items.UnmarshalShareDef(pr.Share.Def)
	if err != nil {
		return items.Approval{}, BuiltApproval{}, err
	}
	now := c.Now()
	if err := c.checkGroupApproval(st, pr, def, rights); err != nil {
		return items.Approval{}, BuiltApproval{}, err
	}
	// The grant id is GrantIDFor the request (P2-10): every approver of
	// it computes the same.
	app := items.Approval{RequestID: pr.Request.RequestID, NotBefore: now.Unix(), NotAfter: now.Add(dur).Unix(), Uses: uses, Rights: rights}
	var prior []wire.Signed
	if p := pr.Pending; p != nil {
		if p.Epoch != def.Epoch {
			return app, BuiltApproval{}, fmt.Errorf("%w: the pending grant is of share epoch %d, this approval of %d", ErrEpochChanged, p.Epoch, def.Epoch)
		}
		if p.Uses != uses || p.Rights != rights {
			return app, BuiltApproval{}, fmt.Errorf("%w: the pending grant is for %s, this approval for %s", ErrMismatch,
				termsText(p.Uses, p.Rights), termsText(uses, rights))
		}
		app.NotBefore = p.NotBefore
		if ceil := ceilingOf(st, pr.Version); ceil > 0 && app.NotAfter-app.NotBefore > int64(ceil) {
			app.NotAfter = app.NotBefore + int64(ceil)
		}
		prior = pr.pending
	}
	// The reason is encrypted to the grantee and the scope's admins (R40a).
	envs, err := items.SealApprovalReason(st, pr.Version, c.cfg.Keys.KeyID(), pr.Requester, &app, reason)
	if err != nil {
		return app, BuiltApproval{}, err
	}
	sr, err := wire.UnmarshalSigned(pr.Share.Share)
	if err != nil {
		return app, BuiltApproval{}, err
	}
	rec, err := items.UnmarshalShareRecord(sr.Body)
	if err != nil {
		return app, BuiltApproval{}, err
	}
	var sa wire.Signed
	err = c.cfg.Keys.With(func(id *identity.Identity) error {
		var err error
		if pr.GroupKey != nil {
			sa, err = items.ApproveGroup(pr.Version, def, rec, id, *pr.GroupKey, app)
		} else {
			sa, err = items.Approve(pr.Version, def, rec, id, pr.Requester, app)
		}
		return err
	})
	ba := BuiltApproval{Signed: sa, Envelopes: envs}
	if err != nil {
		return app, ba, err
	}
	got, err := items.ValidPending(st, pr.Version, append(slices.Clone(prior), sa), now)
	if err != nil {
		return app, ba, err
	}
	if err := items.CheckGrantDef(pr.Version, def, got); err != nil {
		return app, ba, err
	}
	return got.Approvals[len(got.Approvals)-1], ba, nil
}

// ceilingOf is the effective grant ceiling in seconds of ver's (scope,
// tier) on st, as items.ValidPending applies it (0: until revoked).
func ceilingOf(st *teamlog.State, ver items.Version) uint64 {
	c := st.Policy(ver.Scope, uint8(ver.Tier)).Ceiling
	if ver.Tier == items.TierSensitive && (c == 0 || c > teamlog.SensitiveMaxCeiling) {
		c = teamlog.SensitiveMaxCeiling
	}
	return c
}

// termsText says a grant's uses and rights.
func termsText(uses uint32, rights uint8) string {
	u := "unlimited uses"
	if uses > 0 {
		u = fmt.Sprintf("%d use(s)", uses)
	}
	if rights == items.RightsEdit {
		return u + ", use and edit"
	}
	return u + ", use"
}

// PostApproval sends a built approval and its reason envelopes to the
// server.
func (c *Client) PostApproval(ctx context.Context, ba BuiltApproval) error {
	return c.do(ctx, func(s *session) error {
		_, err := s.call(proto.TypePostApproval, proto.Reasoned{Signed: ba.Signed.Marshal(), Envelopes: ba.Envelopes}.Marshal())
		return err
	})
}

// DropRequest removes a request from the inbox (after a decision).
func (c *Client) DropRequest(b []byte) bool {
	return c.dropInbox(func(in *Inbox) *[][]byte { return &in.Requests }, b)
}

// DropJoin removes a join request from the inbox.
func (c *Client) DropJoin(b []byte) bool {
	return c.dropInbox(func(in *Inbox) *[][]byte { return &in.Joins }, b)
}

// DropAlarm removes an alarm from the inbox (acknowledged by the user).
func (c *Client) DropAlarm(b []byte) bool {
	return c.dropInbox(func(in *Inbox) *[][]byte { return &in.Alarms }, b)
}

func (c *Client) dropInbox(list func(*Inbox) *[][]byte, b []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := list(&c.inbox)
	n := len(*l)
	*l = slices.DeleteFunc(slices.Clone(*l), func(x []byte) bool { return bytes.Equal(x, b) })
	return len(*l) != n
}

// Revoke revokes a grant on the server (an admin of its scope, or its
// grantee) and drops it from the cache.
func (c *Client) Revoke(ctx context.Context, grant [16]byte) error {
	err := c.do(ctx, func(s *session) error {
		_, err := s.call(proto.TypeRevoke, proto.GrantID{ID: grant}.Marshal())
		return err
	})
	if err == nil {
		c.cfg.Cache.Remove(grant)
	}
	return err
}

// Deny tells the server this admin denied pr (P6-11): in one session it
// reads the item's current version for its scope, then posts a deny
// signed under items.DomainDeny (TypeDeny). The server records it and
// counts it for the after-denial rule; the requester is never told, and
// the request stays for the other admins.
func (c *Client) Deny(ctx context.Context, pr PendingRequest) error {
	if c.State() == nil {
		return ErrNoHead
	}
	return c.do(ctx, func(s *session) error {
		ver, _, err := s.getVersion(pr.Request.ItemID, 0)
		if err != nil {
			return err
		}
		d := items.Deny{TeamID: c.cfg.TeamID, RequestID: pr.Request.RequestID, ItemID: pr.Request.ItemID,
			Scope: ver.Scope, Requester: pr.Request.Requester}
		sd, err := c.cfg.Keys.Sign(items.DomainDeny, d.Marshal())
		if err != nil {
			return err
		}
		_, err = s.call(proto.TypeDeny, proto.Blob{Data: sd.Marshal()}.Marshal())
		return err
	})
}

// PostAudit sends a signed audit event to the server (spec §11.1).
func (c *Client) PostAudit(ctx context.Context, ev AuditEvent) error {
	s, err := c.cfg.Keys.Sign(proto.DomainAudit, ev.Marshal())
	if err != nil {
		return err
	}
	return c.do(ctx, func(ss *session) error {
		signed := s.Marshal()
		resp, err := ss.call(proto.TypePostAudit, proto.Blob{Data: signed}.Marshal())
		if err != nil {
			return err
		}
		idx, err := proto.UnmarshalIndex(resp) // the event's chain record (P6-6)
		if err != nil {
			return err
		}
		c.addReceipt(Receipt{Index: idx.Index, Kind: chain.KindEvent, Digest: sha256.Sum256(signed), Made: c.Now().Unix()})
		return nil
	})
}
