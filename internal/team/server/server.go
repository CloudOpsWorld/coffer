// Package server is the team relay server (spec §10): it keeps the team
// log and publishes its witness co-signed tree heads, stores item versions,
// grants and mailboxes, releases W only against a valid grant, and holds
// and rotates the knock key.
//
// Every connection arrives through transport (knock, TLS 1.3, bind). The
// server then classifies the peer again from the current team state, on
// every frame, and allows each class only its operations (R3):
//
//   - before genesis, anyone who passed the knock: Bootstrap with the
//     bootstrap token, then AppendLog of the genesis entry;
//   - members: the member operations;
//   - witnesses (and, until the handover head is published, the previous
//     witness set): GetLog, GetHead, GetProofs and CoSign;
//   - anyone else: JoinRequest with an unused invite token, then the
//     session ends.
//
// Any other frame closes the session without a response. PeerCheck
// refuses at TLS the keys of removed members, and every other non-member
// key while no invite is open.
//
// One mutex serialises every state change and the store writes it makes,
// which is what makes PutVersion a compare-and-swap with the stored current
// version as prev (N11), and FetchW's check, use count and release record
// one step.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
	"coffer/internal/team/store"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/transport"
	"coffer/internal/team/wire"
)

// Timing (spec §9.3, §10.2).
const (
	// RepublishAfter: the server makes a new head candidate when the
	// published head is this old, so that witnesses can co-sign it before
	// the 5-minute mark (R18) and no honest head is older than
	// teamlog.DefaultMaxHeadAge.
	RepublishAfter = 4 * time.Minute
	// KnockRotation is the routine knock key rotation period.
	KnockRotation = 30 * 24 * time.Hour
	// RemovalBatch: a member removal rotates the knock key this long after
	// the first removal not yet covered, so removals in the same window
	// share one rotation; with TickInterval it stays within an hour.
	RemovalBatch = 50 * time.Minute
	// KnockGrace is how long a replaced knock key stays valid.
	KnockGrace = 24 * time.Hour
	// TickInterval is how often Serve runs the timers.
	TickInterval = 30 * time.Second
	// IdleTimeout bounds the wait for each frame and each response write.
	IdleTimeout = 2 * time.Minute
	// MaxSessions and MaxSessionsPerPeer cap concurrent sessions.
	MaxSessions        = 1024
	MaxSessionsPerPeer = 8
	// MaxStrangerSessions caps the sessions of keys that are neither
	// members nor witnesses (bootstrap and join sessions) all together, so
	// a knock-key holder minting fresh keys cannot take the member slots.
	// At the cap the oldest stranger session is closed for a new one. A
	// stranger session lives at most StrangerLifetime from accept (one
	// absolute deadline) and carries one Bootstrap (then one AppendLog)
	// or one JoinRequest.
	MaxStrangerSessions = 16
	StrangerLifetime    = 10 * time.Second
	// MaxMailbox caps the items one mailbox holds (R27); MailAck deletes
	// a member's items up to a cursor. Requests and approvals are refused
	// at the cap (CodeFull). Critical items (knock keys, revocation
	// notices, join requests: proto.CriticalMail) are never refused: they
	// evict the oldest non-critical item, or go over the cap if every held
	// item is critical (they are bounded by their triggers: rotations,
	// one notice per grant, one per invite and admin).
	MaxMailbox = 1 << 16
	// MaxAuditPerMember caps one member's stored audit events.
	MaxAuditPerMember = 1 << 20
	// MaxOpenInvites caps unused invites; MaxInviteLife their lifetime.
	// An invite lives at most as long as a replaced knock key stays
	// valid, so the knock key the invite code carries (current when it was
	// made) still opens the port for the whole life of the invite.
	MaxOpenInvites = 256
	MaxInviteLife  = KnockGrace
)

// Config configures a server.
type Config struct {
	Dir        string
	NodeKey    ed25519.PrivateKey
	StorageKey []byte
	// KnockKeys, if non-nil, replaces the server's own knock keys for the
	// listener (a front node fed by the log shard). The server still
	// generates, rotates and delivers its own.
	KnockKeys func() [][]byte
	// Now is the clock (nil: time.Now). Grant windows, head times and
	// rotations use it; network deadlines use the real clock.
	Now func() time.Time
}

// candidate is a head the server has signed and asks witnesses to
// co-sign; state is the log state it covers.
type candidate struct {
	ch    teamlog.CoSigned
	body  []byte
	state *teamlog.State
}

// peerView is what PeerCheck reads, replaced as a whole on every change.
type peerView struct {
	genesis     bool
	members     map[[32]byte]bool
	witnesses   map[[32]byte]bool
	removed     map[[32]byte]bool
	inviteUntil time.Time
}

// Server is a team relay server.
type Server struct {
	cfg    Config
	now    func() time.Time
	st     *store.Store
	nodeID [32]byte

	mu         sync.Mutex
	cur        *teamlog.State // nil before genesis
	leaves     [][32]byte
	pub        *teamlog.State // state at the published head
	published  *teamlog.CoSigned
	handovers  []teamlog.CoSigned
	cand       *candidate
	knock      []store.KnockKey // oldest first
	rotateDue  time.Time
	everMember map[[32]byte]bool

	view atomic.Pointer[peerView]
	keys atomic.Pointer[[][]byte]

	// post holds work queued under s.mu to run after it is released
	// (the per-member seals of a knock rotation, R28).
	post []func()
	// knockRetry holds knock key mail whose delivery failed, retried by
	// tick.
	knockRetry map[[32]byte][]byte

	sessMu           sync.Mutex
	sessions         map[*transport.Conn]*sessInfo
	strangerQ        []*transport.Conn // stranger sessions, oldest first
	perPeer          map[[32]byte]int
	strangers        int
	evictions        int           // stranger sessions closed at the cap (tests)
	maxStrangers     int           // MaxStrangerSessions (tests lower it)
	strangerLifetime time.Duration // StrangerLifetime (tests lower it)
	maxMailbox       uint64        // MaxMailbox (tests lower it)
	closing          bool
}

// Init prepares a new server directory: the bootstrap token (only its
// SHA-256 is stored) and the bootstrap knock key (stored under the storage
// key). It refuses a directory that already has a log or knock keys.
func Init(dir string, storageKey []byte, now time.Time) (token [32]byte, knockKey []byte, err error) {
	st, err := store.Open(dir)
	if err != nil {
		return token, nil, err
	}
	defer st.Close()
	if err := st.SetStorageKey(storageKey); err != nil {
		return token, nil, err
	}
	if st.LogLen() != 0 {
		return token, nil, errors.New("server: directory already holds a team")
	}
	if _, err := st.KnockKeys(); !errors.Is(err, store.ErrNotFound) {
		return token, nil, errors.New("server: directory already initialised")
	}
	knockKey = make([]byte, 32)
	if _, err := rand.Read(token[:]); err != nil {
		return token, nil, err
	}
	if _, err := rand.Read(knockKey); err != nil {
		return token, nil, err
	}
	if err := st.PutKnockKeys([]store.KnockKey{{Key: knockKey, Created: now.Unix()}}); err != nil {
		return token, nil, err
	}
	if err := st.PutBootstrap(sha256.Sum256(token[:])); err != nil {
		return token, nil, err
	}
	return token, knockKey, nil
}

// New opens the server's directory and rebuilds its state from the log.
func New(cfg Config) (*Server, error) {
	if len(cfg.NodeKey) != ed25519.PrivateKeySize {
		return nil, errors.New("server: bad node key")
	}
	s := &Server{
		cfg: cfg, now: cfg.Now,
		nodeID:     wire.KeyID(cfg.NodeKey.Public().(ed25519.PublicKey)),
		everMember: make(map[[32]byte]bool),
		sessions:   make(map[*transport.Conn]*sessInfo),
		knockRetry: make(map[[32]byte][]byte),
		perPeer:    make(map[[32]byte]int),

		maxStrangers:     MaxStrangerSessions,
		strangerLifetime: StrangerLifetime,
		maxMailbox:       MaxMailbox,
	}
	if s.now == nil {
		s.now = time.Now
	}
	st, err := store.Open(cfg.Dir)
	if err != nil {
		return nil, err
	}
	s.st = st
	if err := s.load(); err != nil {
		st.Close()
		return nil, err
	}
	return s, nil
}

// load replays the log, reloads the heads and the knock keys.
func (s *Server) load() error {
	if err := s.st.SetStorageKey(s.cfg.StorageKey); err != nil {
		return err
	}
	ks, err := s.st.KnockKeys()
	if err != nil {
		return fmt.Errorf("server: knock keys: %w (run init first)", err)
	}
	s.knock = ks
	n := s.st.LogLen()
	entries, err := s.st.LogRange(0, n)
	if err != nil {
		return err
	}
	var pubSize uint64
	head, err := s.st.Head()
	switch {
	case err == nil:
		s.published = &head
		pubSize = head.Head.Size
	case errors.Is(err, store.ErrNotFound):
	default:
		return err
	}
	if pubSize > n {
		return fmt.Errorf("%w: published head is past the log", store.ErrCorrupt)
	}
	if n > 0 {
		if pubSize > 0 {
			if s.pub, err = teamlog.Replay(entries[:pubSize]); err != nil {
				return fmt.Errorf("server: replay: %w", err)
			}
			s.cur = s.pub
		}
		for _, e := range entries[pubSize:] {
			if s.cur, err = teamlog.Apply(s.cur, e); err != nil {
				return fmt.Errorf("server: replay: %w", err)
			}
		}
		for _, e := range entries {
			s.leaves = append(s.leaves, merkle.LeafHash(e.Marshal()))
			for _, k := range addedKeys(e) {
				s.everMember[k] = true
			}
		}
	}
	if s.handovers, err = s.st.HandoverHeads(); err != nil {
		return err
	}
	s.publishKeys()
	s.refreshView()
	return nil
}

// addedKeys returns the member keys an entry adds (genesis founders and
// member adds), for the removed-member set.
func addedKeys(e teamlog.Entry) [][32]byte {
	switch e.Kind {
	case teamlog.KindGenesis:
		var g teamlog.Genesis
		if g.Unmarshal(e.Body) == nil {
			return [][32]byte{wire.KeyID(g.Founders[0].Public.Sign), wire.KeyID(g.Founders[1].Public.Sign)}
		}
	case teamlog.KindMemberAdd:
		var m teamlog.MemberAdd
		if m.Unmarshal(e.Body) == nil {
			return [][32]byte{wire.KeyID(m.Member.Sign)}
		}
	}
	return nil
}

// Close closes the store. Call it after Serve has returned.
func (s *Server) Close() error { return s.st.Close() }

// TLSConfig is the listener's TLS configuration: the node key, and
// PeerCheck for clients.
func (s *Server) TLSConfig() *tls.Config { return transport.ServerTLS(s.cfg.NodeKey, s.PeerCheck) }

// PeerCheck is the TLS client check (R3). It refuses removed members
// always; before genesis it admits anyone who passed the knock (the
// bootstrap token is checked in the session); after genesis it admits
// members and witnesses, and other keys only while an invite is open. It
// reads the current state on every handshake.
func (s *Server) PeerCheck(pub ed25519.PublicKey) error {
	v := s.view.Load()
	id := wire.KeyID(pub)
	switch {
	case v.removed[id]:
		return errors.New("removed member")
	case !v.genesis, v.members[id], v.witnesses[id]:
		return nil
	case s.now().Before(v.inviteUntil):
		return nil // restricted session: JoinRequest only
	}
	return errors.New("not a member")
}

// KnockKeys returns the knock keys the listener accepts, current first.
func (s *Server) KnockKeys() [][]byte {
	if s.cfg.KnockKeys != nil {
		return s.cfg.KnockKeys()
	}
	return *s.keys.Load()
}

// witnessKeys is the witness set whose co-signatures count: the current
// set, plus the previous one while the handover head is not published.
// Call with s.mu held.
func (s *Server) witnessKeys() map[[32]byte]ed25519.PublicKey {
	out := make(map[[32]byte]ed25519.PublicKey)
	if s.cur == nil {
		return out
	}
	for _, w := range s.cur.Witnesses {
		out[wire.KeyID(w)] = w
	}
	if s.pub != nil && s.pub.WitnessEpoch != s.cur.WitnessEpoch {
		for _, w := range s.pub.Witnesses {
			out[wire.KeyID(w)] = w
		}
	}
	return out
}

// refreshView rebuilds PeerCheck's view. Call with s.mu held (or before
// the server is shared).
func (s *Server) refreshView() {
	v := &peerView{
		genesis:   s.cur != nil,
		members:   make(map[[32]byte]bool),
		witnesses: make(map[[32]byte]bool),
		removed:   make(map[[32]byte]bool),
	}
	if s.cur != nil {
		for id := range s.cur.Members {
			v.members[id] = true
		}
		for id := range s.witnessKeys() {
			v.witnesses[id] = true
		}
		for id := range s.everMember {
			if !v.members[id] {
				v.removed[id] = true
			}
		}
		v.inviteUntil = s.st.InvitesUntil()
	}
	s.view.Store(v)
}

// publishKeys sets the listener's knock keys from s.knock, current first.
func (s *Server) publishKeys() {
	ks := make([][]byte, 0, len(s.knock))
	for i := len(s.knock) - 1; i >= 0; i-- {
		ks = append(ks, s.knock[i].Key)
	}
	s.keys.Store(&ks)
}

// pruneKnock drops keys replaced more than KnockGrace ago. It reports
// whether anything was dropped.
func (s *Server) pruneKnock(now time.Time) bool {
	keep := s.knock[:0:0]
	for i, k := range s.knock {
		if i == len(s.knock)-1 || now.Before(time.Unix(s.knock[i+1].Created, 0).Add(KnockGrace)) {
			keep = append(keep, k)
		}
	}
	dropped := len(keep) != len(s.knock)
	s.knock = keep
	return dropped
}

// rotateKnock makes a new knock key, stores it, and seals it to every
// member's mailbox (spec §10.2). Call with s.mu held.
func (s *Server) rotateKnock(now time.Time) error {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	old := s.knock
	s.knock = append(append([]store.KnockKey(nil), old...), store.KnockKey{Key: k, Created: now.Unix()})
	s.pruneKnock(now)
	if err := s.st.PutKnockKeys(s.knock); err != nil {
		s.knock = old
		return err
	}
	s.publishKeys()
	s.rotateDue = time.Time{}
	recips := make(map[[32]byte][]byte, len(s.cur.Members))
	for id, m := range s.cur.Members {
		recips[id] = m.Public.Enc
	}
	kc := slices.Clone(k) // deliverKnock wipes its copy; s.knock keeps k
	s.post = append(s.post, func() { s.deliverKnock(kc, now.Unix(), recips) })
	return nil
}

// sealHook, when set, runs before each knock key seal (tests).
var sealHook func()

// deliverFail, when set, makes deliveries to the members it returns true
// for fail (tests).
var deliverFail func(member [32]byte) bool

// deliver puts mail in member's mailbox under MaxMailbox; critical per
// proto.CriticalMail. Call with s.mu held.
func (s *Server) deliver(member [32]byte, kind uint8, body []byte) error {
	if deliverFail != nil && deliverFail(member) {
		return errors.New("delivery failed (test)")
	}
	_, err := s.st.Deliver(member, kind, body, s.maxMailbox, proto.CriticalMail(kind))
	return err
}

// deliverKnock seals key k (a copy it wipes) to each recipient without holding s.mu (R28:
// one X-Wing encapsulation per member), then delivers under s.mu to those
// still members. A failed delivery is retried by tick; a member can also
// fetch the current key with KnockKey.
func (s *Server) deliverKnock(k []byte, created int64, recips map[[32]byte][]byte) {
	defer secmem.Wipe(k)
	sealed := make(map[[32]byte][]byte, len(recips))
	for id, enc := range recips {
		if sealHook != nil {
			sealHook()
		}
		b, err := identity.SealTo(enc, proto.InfoKnock, k)
		if err != nil {
			continue
		}
		sealed[id] = proto.Sealed{N: uint64(created), Sealed: b}.Marshal()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, body := range sealed {
		if s.cur == nil || !s.isMember(id) {
			continue
		}
		if s.deliver(id, proto.MailKnockKey, body) != nil {
			s.knockRetry[id] = body
		}
	}
}

// runPost runs (outside s.mu) the work queued under it. Call right after
// releasing s.mu, with the list taken under it.
func runPost(fs []func()) {
	for _, f := range fs {
		f()
	}
}

// newCandidate signs a head over the whole log at now. Call with s.mu held.
func (s *Server) newCandidate(now time.Time) {
	h := teamlog.TreeHead{
		TeamID: s.cur.TeamID, GenesisHash: s.cur.GenesisHash,
		Size: s.cur.Seq, Root: merkle.Root(s.leaves), Time: now.Unix(),
	}
	body := h.Marshal()
	s.cand = &candidate{
		ch:    teamlog.CoSigned{Head: h, Server: wire.Sign(s.cfg.NodeKey, teamlog.HeadDomain, body)},
		body:  body,
		state: s.cur,
	}
}

// tryPublish publishes the candidate if it now has its quorum (both
// quorums across a witness change, R17). Call with s.mu held.
func (s *Server) tryPublish(now time.Time) (bool, error) {
	c := s.cand
	if teamlog.CheckHead(s.pub, c.state, c.ch, now) != nil {
		return false, nil
	}
	handover := s.pub != nil && c.state.WitnessEpoch != s.pub.WitnessEpoch
	if handover {
		if err := teamlog.CheckHandoverHead(s.pub, c.state, c.ch, now); err != nil {
			return false, nil
		}
		if err := s.st.PutHandoverHead(c.ch); err != nil {
			return false, err
		}
		s.handovers = append(s.handovers, c.ch)
	}
	if err := s.st.PutHead(c.ch); err != nil {
		return false, err
	}
	ch := c.ch
	s.published, s.pub, s.cand = &ch, c.state, nil
	s.refreshView()
	return true, nil
}

// tick runs the timers at now: knock rotation (every 30 days, and after a
// removal), dropping lapsed knock keys, and head republication (R18).
func (s *Server) tick(now time.Time) {
	s.mu.Lock()
	s.tickLocked(now)
	post := s.post
	s.post = nil
	s.mu.Unlock()
	runPost(post)
}

func (s *Server) tickLocked(now time.Time) {
	if s.cur == nil {
		return
	}
	for id, body := range s.knockRetry {
		if !s.isMember(id) || s.deliver(id, proto.MailKnockKey, body) == nil {
			delete(s.knockRetry, id)
		}
	}
	cur := s.knock[len(s.knock)-1]
	if !now.Before(time.Unix(cur.Created, 0).Add(KnockRotation)) || (!s.rotateDue.IsZero() && !now.Before(s.rotateDue)) {
		s.rotateKnock(now) // on failure, retried at the next tick
	} else if s.pruneKnock(now) {
		if s.st.PutKnockKeys(s.knock) == nil {
			s.publishKeys()
		}
	}
	stale := func(t int64) bool { return !now.Before(time.Unix(t, 0).Add(RepublishAfter)) }
	if s.published == nil || s.published.Head.Size != s.cur.Seq || stale(s.published.Head.Time) {
		if s.cand == nil || s.cand.state != s.cur || stale(s.cand.ch.Head.Time) {
			s.newCandidate(now)
		}
	}
	s.refreshView() // invites expire
}

// ---- sessions ----

type class int

const (
	classBoot class = iota
	classMember
	classWitness
	classStranger
)

type session struct {
	pub          ed25519.PublicKey
	id           [32]byte
	bootTried    bool // a Bootstrap was attempted (one per session)
	bootstrapped bool
	done         bool // the session's single stranger attempt is over
}

// sessInfo is a registered connection's session state.
type sessInfo struct {
	stranger, evicted bool
}

func newSession(pub ed25519.PublicKey) *session {
	return &session{pub: pub, id: wire.KeyID(pub)}
}

// classify reads the peer's class from the current state. Call with s.mu
// held.
func (s *Server) classify(ss *session) class {
	switch {
	case s.cur == nil:
		return classBoot
	case s.isMember(ss.id):
		return classMember
	}
	if _, ok := s.witnessKeys()[ss.id]; ok {
		return classWitness
	}
	return classStranger
}

func (s *Server) isMember(id [32]byte) bool {
	_, ok := s.cur.Members[id]
	return ok
}

var allowed = map[class]map[uint16]bool{
	classBoot: {proto.TypeBootstrap: true, proto.TypeAppendLog: true},
	classMember: {
		proto.TypeAppendLog: true, proto.TypeGetLog: true, proto.TypeGetHead: true, proto.TypeGetProofs: true,
		proto.TypeSync: true, proto.TypePutVersion: true, proto.TypeGetVersion: true, proto.TypePostRequest: true,
		proto.TypePostApproval: true, proto.TypeRevoke: true, proto.TypeFetchW: true, proto.TypePostAudit: true,
		proto.TypeInvite: true, proto.TypeKnockKey: true, proto.TypeMailAck: true,
	},
	classWitness:  {proto.TypeGetLog: true, proto.TypeGetHead: true, proto.TypeGetProofs: true, proto.TypeCoSign: true},
	classStranger: {proto.TypeJoinRequest: true},
}

// handle runs one request frame. It returns the response (type 0: none)
// and whether the session continues. A frame of an unknown type, over its
// size cap, or not allowed for the peer's class closes the session with no
// response.
func (s *Server) handle(ss *session, typ uint16, body []byte) (uint16, []byte, bool) {
	max, ok := proto.MaxBody(typ)
	if !ok || len(body) > max {
		return 0, nil, false
	}
	s.mu.Lock()
	rt, rb, keep := s.handleLocked(ss, typ, body)
	post := s.post
	s.post = nil
	s.mu.Unlock()
	runPost(post)
	return rt, rb, keep
}

func (s *Server) handleLocked(ss *session, typ uint16, body []byte) (uint16, []byte, bool) {
	cls := s.classify(ss)
	switch {
	case ss.done, !allowed[cls][typ],
		cls == classBoot && typ == proto.TypeAppendLog && !ss.bootstrapped,
		cls == classBoot && typ == proto.TypeBootstrap && ss.bootTried:
		return 0, nil, false
	}
	now := s.now()
	var resp []byte
	var perr *proto.Error
	switch typ {
	case proto.TypeBootstrap:
		perr = s.bootstrap(ss, body)
	case proto.TypeAppendLog:
		resp, perr = s.appendLog(body, now)
	case proto.TypeGetLog:
		resp, perr = s.getLog(body)
	case proto.TypeGetHead:
		resp = proto.Heads{Published: s.published, Candidate: s.candidateHead()}.Marshal()
	case proto.TypeGetProofs:
		resp, perr = s.getProofs(body)
	case proto.TypeSync:
		resp, perr = s.sync(ss, body)
	case proto.TypePutVersion:
		perr = s.putVersion(ss, body, now)
	case proto.TypeGetVersion:
		resp, perr = s.getVersion(ss, body)
	case proto.TypePostRequest:
		perr = s.postRequest(ss, body)
	case proto.TypePostApproval:
		perr = s.postApproval(ss, body, now)
	case proto.TypeRevoke:
		perr = s.revoke(ss, body)
	case proto.TypeFetchW:
		resp, perr = s.fetchW(ss, body, now)
	case proto.TypePostAudit:
		perr = s.postAudit(ss, body)
	case proto.TypeInvite:
		perr = s.invite(ss, body, now)
	case proto.TypeJoinRequest:
		perr = s.joinRequest(ss, body, now)
	case proto.TypeCoSign:
		resp, perr = s.coSign(ss, body, now)
	case proto.TypeKnockKey:
		resp, perr = s.knockKey(ss)
	case proto.TypeMailAck:
		perr = s.mailAck(ss, body)
	}
	// A stranger session carries one attempt: a Bootstrap (which, if it
	// succeeds, allows one AppendLog) or a JoinRequest; it ends after it
	// or at its first refusal.
	keep := cls == classMember || cls == classWitness ||
		(cls == classBoot && typ == proto.TypeBootstrap && perr == nil)
	if !keep {
		ss.done = true
	}
	if perr != nil {
		return proto.TypeError, perr.Marshal(), keep
	}
	if resp == nil {
		resp = []byte{}
	}
	return proto.Resp(typ), resp, keep
}

func (s *Server) candidateHead() *teamlog.CoSigned {
	if s.cand == nil {
		return nil
	}
	ch := s.cand.ch
	return &ch
}

func (s *Server) bootstrap(ss *session, body []byte) *proto.Error {
	ss.bootTried = true
	r, err := proto.UnmarshalBootstrap(body)
	if err != nil {
		return proto.Errf(proto.CodeMalformed, "bootstrap: %v", err)
	}
	want, err := s.st.Bootstrap()
	got := sha256.Sum256(r.Token[:])
	if err != nil || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return proto.Errf(proto.CodeRefused, "bootstrap: wrong token")
	}
	ss.bootstrapped = true
	return nil
}

// Serve accepts connections from ln until ctx is done, then closes ln and
// every session and returns nil. It also runs the timers (tick).
func (s *Server) Serve(ctx context.Context, ln *transport.Listener) error {
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(TickInterval)
		defer t.Stop()
		s.tick(s.now())
		for {
			select {
			case <-t.C:
				s.tick(s.now())
			case <-stop:
				return
			}
		}
	}()
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		ln.Close()
		s.sessMu.Lock()
		s.closing = true
		for c := range s.sessions {
			c.Close()
		}
		s.sessMu.Unlock()
	}()
	var err error
	for {
		c, aerr := ln.Accept()
		if aerr != nil {
			if ctx.Err() == nil && !errors.Is(aerr, net.ErrClosed) {
				err = aerr
			}
			break
		}
		stranger, ok := s.addSession(c)
		if !ok {
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.dropSession(c)
			s.serveConn(c, stranger)
		}()
	}
	close(stop)
	s.sessMu.Lock()
	s.closing = true
	for c := range s.sessions {
		c.Close()
	}
	s.sessMu.Unlock()
	wg.Wait()
	return err
}

// addSession registers c unless a cap is reached. It reports whether the
// peer is a stranger (neither a member nor a witness: bootstrap and join
// sessions), which share MaxStrangerSessions.
func (s *Server) addSession(c *transport.Conn) (stranger, ok bool) {
	id := wire.KeyID(c.Peer())
	v := s.view.Load()
	stranger = !v.genesis || (!v.members[id] && !v.witnesses[id])
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.closing || len(s.sessions) >= MaxSessions || s.perPeer[id] >= MaxSessionsPerPeer {
		return stranger, false
	}
	if stranger && s.strangers >= s.maxStrangers {
		if len(s.strangerQ) == 0 {
			return stranger, false
		}
		// Evict the oldest stranger session; its goroutine unregisters it.
		old := s.strangerQ[0]
		s.strangerQ = s.strangerQ[1:]
		s.sessions[old].evicted = true
		s.strangers--
		s.evictions++
		old.Close()
	}
	s.sessions[c] = &sessInfo{stranger: stranger}
	s.perPeer[id]++
	if stranger {
		s.strangers++
		s.strangerQ = append(s.strangerQ, c)
	}
	return stranger, true
}

func (s *Server) dropSession(c *transport.Conn) {
	c.Close()
	id := wire.KeyID(c.Peer())
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if in := s.sessions[c]; in != nil && in.stranger && !in.evicted {
		s.strangers--
		if i := slices.Index(s.strangerQ, c); i >= 0 {
			s.strangerQ = slices.Delete(s.strangerQ, i, i+1)
		}
	}
	delete(s.sessions, c)
	if s.perPeer[id]--; s.perPeer[id] <= 0 {
		delete(s.perPeer, id)
	}
}

// serveConn runs one session: a request, a response, under IdleTimeout
// each (StrangerTimeout for a stranger) (N9: transport sets no deadline of
// its own).
func (s *Server) serveConn(c *transport.Conn, stranger bool) {
	ss := newSession(c.Peer())
	if stranger {
		c.SetDeadline(time.Now().Add(s.strangerLifetime)) // absolute
	}
	for {
		if !stranger {
			c.SetDeadline(time.Now().Add(IdleTimeout))
		}
		typ, body, err := c.ReadFrame()
		if err != nil {
			return
		}
		rt, rb, keep := s.handle(ss, typ, body)
		if rt != 0 {
			if c.WriteFrame(rt, rb) != nil {
				return
			}
		}
		if !keep {
			return
		}
	}
}

// wipe clears a W copy.
func wipe(b []byte) { secmem.Wipe(b) }
