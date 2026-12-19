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
//     witness set, R30): GetLog, GetHead, GetProofs, CoSign, KnockKey
//     (the key in the clear inside TLS: a witness has no encryption key)
//     and Alarm;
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
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/chain"
	"coffer/internal/team/flagset"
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
	// one notice per grant, one per invite and admin). An alert
	// (proto.MailAlert) evicts only the oldest alert from this server, and
	// is not delivered if the mailbox holds none (F7, alerts.go).
	MaxMailbox = 1 << 16
	// MaxAuditBytes caps one member's stored audit events, in bytes:
	// 16 MiB is about 4096 events of the largest size (proto.MaxAuditEvent)
	// and tens of thousands of typical ones; a team of 1000 members holds
	// at most 16 GiB.
	MaxAuditBytes = 16 << 20
	// MaxHeldRequests caps the access requests one member has waiting in
	// one admin's mailbox, so a member cannot fill an admin's mailbox.
	MaxHeldRequests = 16
	// MaxOpenInvites caps unused invites; MaxInvitesPerInviter caps one
	// admin's invites whose knock key is live, used or not (so one scope
	// admin cannot use up the team's MaxInviteKnocks);
	// MaxInviteLife is their lifetime (spec §9.2: 7 days).
	//
	// An invite code carries the invite's own knock key, never the
	// team's (R36: a rotation would end a team key 24 h later, inside the
	// invite's life, and an invite code would otherwise leak the team
	// key). The server accepts an invite's key at the knock (see
	// InviteKeyLife):
	//   - while the invite is open;
	//   - once its token is used, until the newcomer is admitted, for at
	//     most 2×PendingLife: an admin proposes the admission within
	//     PendingLife of the join request (propose refuses it later) and
	//     the proposal lives PendingLife. Live here, a knock the server
	//     ignores means a clock off by more than 90 s, which the
	//     newcomer's team-join-wait reports (a non-member gets no further
	//     than TLS);
	//   - once admitted, until the member reaches the server with another
	//     knock key (it fetched the team's over its first member session,
	//     carry-forward N13), for at most PendingLife.
	// MaxInviteKnocks caps the live invite keys, used or not, so a knock
	// costs at most a few dozen HMACs more.
	MaxOpenInvites       = 32
	MaxInvitesPerInviter = 8
	MaxInviteLife        = 7 * 24 * time.Hour
	MaxInviteKnocks      = 64
	// MaxHeldAlarms caps the alarms one witness has waiting in one team
	// admin's mailbox. An alarm is critical mail (never evicted); a
	// witness raises one and then stops, so a few are plenty.
	MaxHeldAlarms = 4
	// RotationWindow is how far back the server keeps each member's
	// releases (detect.go, F9): the rotation lists read s.rot, every
	// (item, version) each member was released in it; the off-hours rule
	// reads s.rel's last 30 days.
	RotationWindow = 90 * 24 * time.Hour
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
	// Logf receives the server's operational warnings (nil: standard
	// error).
	Logf func(format string, a ...any)
	// HeadInterval, when positive, replaces RepublishAfter and
	// AlertBatchInterval (the head and alert batch interval, one by
	// design) (T12-1, T12-7): for tests only. coffer-server sets it only
	// in a testhooks build (COFFER_TEST_HEAD_INTERVAL); a release build
	// never does.
	HeadInterval time.Duration
}

// headInterval is RepublishAfter, or Config.HeadInterval (tests), at
// least minHeadInterval (review m-7: the server does not rely on its one
// caller's bound).
func (s *Server) headInterval() time.Duration {
	if s.cfg.HeadInterval > 0 {
		return max(s.cfg.HeadInterval, minHeadInterval)
	}
	return RepublishAfter
}

// minHeadInterval is the shortest head and batch interval
// Config.HeadInterval sets.
const minHeadInterval = time.Second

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
	outboxErr  string         // the last unreadable-outbox error logged (retryOutbox)
	cur        *teamlog.State // nil before genesis
	leaves     [][32]byte
	pub        *teamlog.State // state at the published head
	hand       *teamlog.State // state right after the latest witness change
	published  *teamlog.CoSigned
	handovers  []teamlog.CoSigned
	cand       *candidate
	knock      []store.KnockKey // oldest first
	rotateDue  time.Time
	dueSaved   bool // rotateDue is on disk
	everMember map[[32]byte]bool
	idx        map[[16]byte]*jobItem // the re-share job index: each item's current version (reshare.go)
	// idxScope is idx's items by scope (indexItem, unindexItem): a scope
	// admin's loss walks that scope's items only (final review M2).
	idxScope map[string]map[[16]byte]struct{}
	// unready holds the pending grants completeReady found invalid on the
	// current state (completeReady: skipped until the state or their
	// approvals change).
	unready map[[16]byte]unreadyMark
	// rekeys is the in-progress re-key bookkeeping of each group
	// (groups.go, rekeyState): memory only, rebuilt from the store.
	rekeys map[[16]byte]*rekeyState
	// orphans marks the groups whose grants left behind by a completed
	// key are still to be revoked (groups.go, retryOrphans).
	orphans map[[16]byte]uint32
	// chainLeaves are the leaves of the server's shard chain (chain.go),
	// loaded from the store and appended to only with it.
	chainLeaves [][32]byte
	// chainTree holds chainLeaves with the roots of their complete
	// subtrees (merkle.Tree), appended to with them, so a root or a proof
	// costs O(log² n), not O(n) (T11-2).
	chainTree *merkle.Tree
	// chainIdx indexes the chain's records (chain.go), rebuilt at load.
	chainIdx chainIndex
	// alertCools are the rate rules' alert cooldowns (at most
	// maxAlertKeys, alertKeysPerRule of a rule; alertKeys counts them per
	// rule), alertOverflow each rule's count not carried by a key
	// (dropped or refused at the cap), alertSweepAt when the earliest key
	// expires, alertDropped each admin's count of alerts evicted or not
	// delivered and alertUnsent the alerts with no recipient (alerts.go):
	// memory only (P6-23).
	alertCools    map[alertKey]*alertCool
	alertKeys     map[uint8]int
	alertOverflow map[uint8]uint32
	alertSweepAt  time.Time
	alertDropped  map[[32]byte]uint32
	alertUnsent   uint32
	// badSeen is the bad-wrap reports recorded, by (reporter, digest),
	// at most maxBadSeen (then started afresh): a repeat is not recorded
	// again (reportBad, review I4). Memory only.
	badSeen map[badSeenKey]bool
	// badNoKey is the cooldown keys a bad-wrap report was recorded under
	// while its rule's key share was full (no cooldown key held it), at
	// most maxBadSeen (then started afresh): a repeat under one, its note
	// worded otherwise, is not recorded again (reportBad, review m-a).
	// Memory only.
	badNoKey map[alertKey]bool
	// alertMu guards alertDropped and serializes deliverAlert, which a
	// batch runs without s.mu (s.post). Taken with or without s.mu, never
	// before it.
	alertMu sync.Mutex
	// decoyQueue and alertQueue are the alerts about members waiting for
	// the next alert batch, due at alertBatchAt (batch.go): decoy alerts
	// (never dropped, sent first) and the others.
	decoyQueue   []queuedAlert
	decoyQIdx    map[decoyKey]int // decoyQueue's index by (subject, item)
	alertQueue   []queuedAlert
	alertBatchAt time.Time
	// batchTrees caches the alert batches' trees report pages prove
	// alerts with (alertBatchTree; its own lock).
	batchTrees batchTreeCache
	// rederiveLog, while rederiveDecoys runs, is the log size its alerts
	// are queued with (queueLog).
	rederiveLog *uint64
	// rules are the alert thresholds in force: the defaults until a rules
	// setting applies; settingSeq each setting target's applied sequence;
	// settingPend the settings waiting for a second signature, in memory
	// only (settings.go; P6-22, P6-23: rebuilt from the store at load).
	rules      map[uint8]proto.RuleSetting
	settingSeq map[settingTarget]uint64
	// settingLogSize: each target's applied setting's LogSize (the floor
	// of the next one's).
	settingLogSize map[settingTarget]uint64
	settingPend    map[settingTarget]*pendingSetting
	// Decoys (P6-13, decoy.go), rebuilt at load from the stored settings:
	// decoys the items an applied setting marks; decoyScope the current
	// scope (its current version's) of every item with an applied decoy
	// setting, marked or not; decoyIdx those items by that scope, sorted
	// by id (TypeSettings pages one scope without decoding the others).
	decoys     map[[16]byte]bool
	decoyScope map[[16]byte]string
	decoyIdx   map[string][][16]byte
	// roles is when each key held each admin role, from the genesis
	// (fed by the replay at load and by appendEntry): a setting's
	// signers are judged at its LogSize on it.
	roles teamlog.RoleHistory
	// The behaviour rules' state (detect.go), memory only (P6-23):
	// reqTimes each member's counted requests within rule 1's Window;
	// denials each member's counted denials (rule 4); rel each member's
	// releases of the last RotationWindow, rebuilt at load (rule 2 only:
	// the rotation lists read rot); use each grant's uses until its window
	// ends, rebuilt at load (rule 3).
	reqTimes map[[32]byte][]reqRec
	denials  map[[32]byte][]denialRec
	rel      map[[32]byte][]relRec
	// rot is the rotation data: each member's released (item, version)
	// of the last RotationWindow, with its latest time and its scope,
	// rebuilt at load (F9; the rotation lists, rotation.go). Bounded by
	// the items' versions, not by the releases. rotIdx holds the same
	// releases by scope, ordered (Reason 0: the Released list's pages).
	// rotPruned is when pruneDetect last walked them. rotPages counts the
	// rotation list pages built, rotSteps the releases they visited
	// (tests).
	rot       map[[32]byte]map[relKey]rotRel
	rotIdx    map[string]*flagset.Set
	rotPruned int64
	rotPages  int
	rotSteps  int
	use       map[[16]byte]*grantUse
	// refMu guards ref, rule 5's refused-connection table: never s.mu
	// (NoteRefusal runs on the listener's goroutines); s.mu is taken
	// before refMu when both are.
	refMu sync.Mutex
	ref   refTable

	view atomic.Pointer[peerView]
	keys atomic.Pointer[[][]byte]

	// cursorK is the key of report cursor tokens (cursorMAC): 32 random
	// bytes made in New, never derived from the node key, wiped at Close
	// (F-1). A token so does not outlive a restart: the report restarts.
	// cursorMu guards it, as pages are cut without s.mu.
	cursorMu sync.RWMutex
	cursorK  []byte

	// post holds work queued under s.mu to run after it is released
	// (the per-member seals of a knock rotation, R28).
	post []func()
	// job is the current request's response work, to run after s.mu is
	// released (GetProofs); taken by handle.
	job              func() ([]byte, *proto.Error)
	sessMu           sync.Mutex
	sessions         map[*transport.Conn]*sessInfo
	strangerQ        []*transport.Conn // stranger sessions, oldest first
	perPeer          map[[32]byte]int
	strangers        int
	evictions        int           // stranger sessions closed at the cap (tests)
	maxStrangers     int           // MaxStrangerSessions (tests lower it)
	strangerLifetime time.Duration // StrangerLifetime (tests lower it)
	maxMailbox       uint64        // MaxMailbox (tests lower it)
	maxHeldRequests  int           // MaxHeldRequests (tests lower it)
	maxHeldAlerts    int           // MaxHeldAlerts (tests lower it)
	maxAlertKeys     int           // MaxAlertKeys (tests lower it)
	alertKeysPerRule int           // alertKeyShare(MaxAlertKeys) (tests lower it)
	maxAuditBytes    uint64        // MaxAuditBytes (tests lower it)
	maxRefusalAlerts int           // MaxRefusalAlertsPerTick (tests change it)
	closing          bool
	// refOver is rule 5's sources over the threshold not yet alerted on
	// one by one (no key left, or lost by the full table): the next
	// aggregate alert's Count (flushRefusals). refOverAt is when that
	// aggregate was last raised: it has its own cooldown (one per
	// AlertCooldown, the count carried to the next). Under s.mu.
	refOver   uint32
	refOverAt time.Time
	// srcKey is the source key of month srcKeyMonth (sourcekeys.go,
	// T12-8), the latest used. Under s.mu. Close wipes it and sets
	// srcClosed: no key is read or made after it (F-8).
	srcKey      []byte
	srcKeyMonth string
	srcClosed   bool
	// srcPruned is when the source keys were last pruned. Under s.mu.
	srcPruned time.Time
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
		nodeID:        wire.KeyID(cfg.NodeKey.Public().(ed25519.PublicKey)),
		everMember:    make(map[[32]byte]bool),
		idx:           make(map[[16]byte]*jobItem),
		idxScope:      make(map[string]map[[16]byte]struct{}),
		sessions:      make(map[*transport.Conn]*sessInfo),
		perPeer:       make(map[[32]byte]int),
		alertCools:    make(map[alertKey]*alertCool),
		alertKeys:     make(map[uint8]int),
		alertOverflow: make(map[uint8]uint32),
		alertDropped:  make(map[[32]byte]uint32),
		reqTimes:      make(map[[32]byte][]reqRec),
		rot:           make(map[[32]byte]map[relKey]rotRel),
		rotIdx:        make(map[string]*flagset.Set),
		denials:       make(map[[32]byte][]denialRec),
		rel:           make(map[[32]byte][]relRec),
		use:           make(map[[16]byte]*grantUse),
		ref:           newRefTable(),

		maxStrangers:     MaxStrangerSessions,
		strangerLifetime: StrangerLifetime,
		maxMailbox:       MaxMailbox,
		maxHeldRequests:  MaxHeldRequests,
		maxHeldAlerts:    MaxHeldAlerts,
		maxAlertKeys:     MaxAlertKeys,
		alertKeysPerRule: alertKeyShare(MaxAlertKeys),
		maxAuditBytes:    MaxAuditBytes,
		maxRefusalAlerts: MaxRefusalAlertsPerTick,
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
	// Last: no error path leaves the key unwiped.
	s.cursorK = make([]byte, 32)
	if _, err := rand.Read(s.cursorK); err != nil {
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
	if err := s.loadChain(); err != nil {
		return err
	}
	if err := s.loadSettings(); err != nil {
		return err
	}
	s.setRefusalRule()
	s.pruneSourceKeys(s.now())
	s.srcPruned = s.now()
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
	// The knock key in force must be replaced if a removal happened after
	// it was made (or it predates genesis) and no rotation is recorded as
	// due: the record is written after the log entry, so a crash between
	// the two loses only the record (I1).
	keySize := ks[len(ks)-1].LogSize
	shrank := false
	hs, err := s.st.HandoverHeads()
	if err != nil {
		return err
	}
	handSizes := make(map[uint64]bool)
	for _, h := range hs {
		handSizes[h.Head.Size] = true
	}
	dropped := false // the epoch reached by the latest witness change dropped a witness
	keyAt := time.Unix(ks[len(ks)-1].Created, 0)
	var coverBy time.Time // a rotation at or after this covers the handovers
	for i, e := range entries {
		ns, err := teamlog.Apply(s.cur, e)
		if err != nil {
			return fmt.Errorf("server: replay: entry %d: %w", i, err)
		}
		if uint64(i) >= keySize && s.cur != nil && lostKey(s.cur, ns) {
			shrank = true
		}
		if s.cur != nil && ns.WitnessEpoch != s.cur.WitnessEpoch {
			s.hand, dropped = ns, lostWitness(s.cur, ns)
		}
		s.roles.Note(s.cur, ns, e.Kind)
		s.cur = ns
		s.noteMembers(ns)
		if uint64(i)+1 == pubSize {
			s.pub = ns
		}
		// A handover head that dropped a witness: its outgoing witnesses
		// could fetch any knock key made before it was published, which
		// is at most DefaultMaxHeadAge after its time (CheckHead), so a key
		// made later than that is safe.
		if handSizes[ns.Seq] && dropped && ns == s.hand {
			for _, h := range hs {
				end := time.Unix(h.Head.Time, 0).Add(teamlog.DefaultMaxHeadAge)
				if h.Head.Size == ns.Seq && !keyAt.After(end) && end.After(coverBy) {
					coverBy = end.Add(time.Second)
				}
			}
		}
		s.leaves = append(s.leaves, merkle.LeafHash(e.Marshal()))
	}
	if due, ok := s.st.RotateDue(); ok {
		s.rotateDue, s.dueSaved = due, true
	} else if s.cur != nil && (shrank || keySize == 0) {
		s.rotateDue = s.now()
	} else if !coverBy.IsZero() {
		// The rotation recorded at the handover is lost; rotate once the
		// head can no longer have been published under the current key.
		_ = s.scheduleRotation(later(s.now(), coverBy)) // on failure, load sees it again
	}
	s.handovers = hs
	s.alertBatchAt = s.nextAlertBatch(s.now())
	if s.cur != nil {
		s.rederiveDecoys() // the decoy alerts a crash before their batch lost
		s.checkLastBatch() // a lost batch file, an unmailed batch
	}
	s.loadReleases(s.now())
	s.rebuildJobs(s.now())
	if s.cur != nil {
		// A crash between the last upload of a group key attempt and its
		// complete mark: re-check every attempt (P3-9).
		for _, ref := range s.st.GroupKeys() {
			if !ref.Rec.Complete {
				s.checkGroupKeyDone(ref.Group, ref.Rec.Rekey, s.now())
			} else if grp, ok := s.cur.Group(ref.Group); ok && grp.Rekey == ref.Rec.Rekey {
				s.markOrphans(ref.Group, ref.Rec.Rekey) // the first tick revokes what a crash left
			}
		}
		s.completeReady(s.now()) // a crash between storing an approval and completing its grant
	}
	// A crash between an admission's append and its invite's record:
	// mark the invites of current members admitted now.
	if s.cur != nil {
		for id := range s.cur.Members {
			_, _ = s.st.InviteAdmitted(id, s.now()) // the next admission or load retries
		}
	}
	s.publishKeys(s.now())
	s.refreshView()
	return nil
}

// noteMembers adds every member of st to everMember (the removed set is
// everMember minus the current members), whatever entry kind added them.
func (s *Server) noteMembers(st *teamlog.State) {
	for id := range st.Members {
		s.everMember[id] = true
	}
}

// lostKey reports whether a key that held the knock key in old (a
// member, or a witness: witnesses fetch it with KnockKey) no longer
// does in ns. Either rotates the knock key, like a member removal.
func lostKey(old, ns *teamlog.State) bool {
	for id := range old.Members {
		if _, ok := ns.Members[id]; !ok {
			return true
		}
	}
	return lostWitness(old, ns)
}

// lostWitness reports whether a witness of old is not a witness of ns.
func lostWitness(old, ns *teamlog.State) bool {
	for _, w := range old.Witnesses {
		if !hasKey(ns.Witnesses, wire.KeyID(w)) {
			return true
		}
	}
	return false
}

// hasKey reports whether keys holds the key with id.
func hasKey(keys []ed25519.PublicKey, id [32]byte) bool {
	for _, k := range keys {
		if wire.KeyID(k) == id {
			return true
		}
	}
	return false
}

// scheduleRotation records that the knock key must rotate at t (on disk
// first, so a restart keeps it), keeping an earlier due time. Call with
// s.mu held.
func (s *Server) scheduleRotation(t time.Time) error {
	if !s.rotateDue.IsZero() {
		if s.dueSaved && !t.Before(s.rotateDue) {
			return nil
		}
		if s.rotateDue.Before(t) {
			t = s.rotateDue // an earlier time not yet on disk
		}
	}
	s.rotateDue, s.dueSaved = t, false // while the server runs, it rotates even if the record failed
	if rotateDueHook != nil {
		if err := rotateDueHook(); err != nil {
			return err
		}
	}
	if err := s.st.SetRotateDue(t); err != nil {
		return err
	}
	s.dueSaved = true
	return nil
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// rotateDueHook, when set, runs before each rotate-due record is written;
// an error stands in for a failed write (tests).
var rotateDueHook func() error

// target is the state the candidate head covers: while a handover is
// pending, the state right after the witness change (R17, R31: the
// outgoing witnesses co-sign that head and read nothing past it); else
// the whole log. Call with s.mu held.
func (s *Server) target() *teamlog.State {
	if s.handoverPending() {
		return s.hand
	}
	return s.cur
}

// handoverPending reports whether a witness change waits for its handover
// head. Call with s.mu held.
func (s *Server) handoverPending() bool {
	return s.pub != nil && s.hand != nil && s.pub.WitnessEpoch != s.cur.WitnessEpoch
}

// readCap is the log size ss may read: an outgoing witness (in the
// previous witness set only, not a member) reads up to the handover head
// (R31). Call with s.mu held.
func (s *Server) readCap(ss *session) uint64 {
	if s.handoverPending() && !s.isMember(ss.id) && !hasKey(s.cur.Witnesses, ss.id) {
		return s.hand.Seq
	}
	return s.cur.Seq
}

// Close wipes the knock keys, the source key in memory and the report
// cursor key, and closes the store. Call it after Serve has returned
// (nothing reads the knock keys any more).
func (s *Server) Close() error {
	s.mu.Lock()
	for _, k := range s.knock {
		wipe(k.Key)
	}
	s.knock = nil
	if ks := s.keys.Load(); ks != nil {
		for _, k := range *ks {
			wipe(k)
		}
	}
	wipe(s.srcKey) // used only under s.mu, so by no tag being made now
	s.srcKey, s.srcKeyMonth, s.srcClosed = nil, "", true
	s.mu.Unlock()
	s.cursorMu.Lock()
	wipe(s.cursorK)
	s.cursorMu.Unlock()
	return s.st.Close()
}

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

// InviteKeyLife is how long a used invite's knock key opens the port
// (see MaxOpenInvites).
var InviteKeyLife = store.InviteKeyLife{BeforeAdmit: 2 * PendingLife, AfterAdmit: PendingLife, KeepExpired: KnockGrace}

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
// The listener gets copies: the knock checker reads them without s.mu, so
// s.knock's keys can be wiped when dropped. A dropped key's published copy
// is left to the garbage collector (a reader may still hold it).
func (s *Server) publishKeys(now time.Time) {
	ks := make([][]byte, 0, len(s.knock))
	for i := len(s.knock) - 1; i >= 0; i-- {
		ks = append(ks, slices.Clone(s.knock[i].Key))
	}
	// Then the live invites' own keys (N13; at most MaxInviteKnocks). On
	// a read failure they are left out (the invites then wait for the
	// next tick); the team keys are never held back.
	if inv, err := s.st.InviteKnockKeys(now, InviteKeyLife); err == nil {
		ks = append(ks, inv...)
	}
	s.keys.Store(&ks)
}

// TeamKnockKeys returns the team's knock keys only, current first,
// without the invites' keys (tests).
func (s *Server) TeamKnockKeys() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	ks := make([][]byte, 0, len(s.knock))
	for i := len(s.knock) - 1; i >= 0; i-- {
		ks = append(ks, slices.Clone(s.knock[i].Key))
	}
	return ks
}

// pruned is ks without the keys replaced more than KnockGrace ago, and the
// dropped ones.
func pruned(ks []store.KnockKey, now time.Time) (keep, dropped []store.KnockKey) {
	for i, k := range ks {
		if i == len(ks)-1 || now.Before(time.Unix(ks[i+1].Created, 0).Add(KnockGrace)) {
			keep = append(keep, k)
		} else {
			dropped = append(dropped, k)
		}
	}
	return keep, dropped
}

// setKnock stores ks as the knock keys, then makes them current and wipes
// the dropped ones (only once stored: a failed write keeps the old set
// whole). Call with s.mu held.
func (s *Server) setKnock(ks, dropped []store.KnockKey) error {
	if err := s.st.PutKnockKeys(ks); err != nil {
		return err
	}
	s.knock = ks
	s.publishKeys(s.now())
	for _, k := range dropped {
		wipe(k.Key)
	}
	return nil
}

// pruneKnock drops keys replaced more than KnockGrace ago. Call with s.mu
// held.
func (s *Server) pruneKnock(now time.Time) {
	if keep, dropped := pruned(s.knock, now); len(dropped) > 0 {
		s.setKnock(keep, dropped) // on failure, retried at the next tick
	}
}

// rotateKnock makes a new knock key, stores it, and seals it to every
// member's mailbox (spec §10.2). Call with s.mu held.
func (s *Server) rotateKnock(now time.Time) error {
	if rotateFail != nil && rotateFail() {
		return errors.New("rotation failed (test)")
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	all := append(slices.Clone(s.knock), store.KnockKey{Key: k, Created: now.Unix(), LogSize: s.cur.Seq})
	if err := s.setKnock(pruned(all, now)); err != nil {
		wipe(k)
		return err
	}
	s.rotateDue, s.dueSaved = time.Time{}, false
	s.st.ClearRotateDue() // on failure, one extra rotation after a restart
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

// rotateFail, when set and true, makes a knock rotation fail (tests).
var rotateFail func() bool

// proofHook, when set, runs before each proof computation (tests).
var proofHook func()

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
		s.notify(id, proto.MailKnockKey, [16]byte{}, body)
	}
}

// notify delivers a notice the server owes member, or queues it on disk
// for tick to retry (one per member, kind and tag: a newer knock key
// replaces an older one). A delivered notice drops any queued one with the
// same kind and tag. Call with s.mu held.
func (s *Server) notify(member [32]byte, kind uint8, tag [16]byte, body []byte) error {
	if s.deliver(member, kind, body) == nil {
		return s.st.DropOut(member, kind, tag)
	}
	return s.st.QueueOut(member, kind, tag, body)
}

// retryOutbox redelivers queued notices that still apply: to members only,
// a revoked notice only for a revoked grant, a grant notice only for a
// complete, unrevoked grant of that member. Call with s.mu held.
//
// An unreadable queued notice does not stop the others (final review
// I-3): Outbox skips it, and it is logged here whenever the set of
// unreadable entries changes (not on every tick).
func (s *Server) retryOutbox() {
	out, err := s.st.Outbox()
	if msg := fmt.Sprint(err); err != nil && msg != s.outboxErr {
		s.logf("team server: queued notices could not be read and are not retried (the others are): %v", err)
		s.outboxErr = msg
	} else if err == nil {
		s.outboxErr = ""
	}
	for _, o := range out {
		valid := s.isMember(o.Member)
		if valid && (o.Kind == proto.MailRevoked || o.Kind == proto.MailGrant) {
			g, err := s.st.Grant(o.Tag)
			valid = err == nil && g.Grantee == o.Member &&
				(o.Kind != proto.MailRevoked || g.Revoked) &&
				(o.Kind != proto.MailGrant || (g.Complete && !g.Revoked))
		}
		if !valid || s.deliver(o.Member, o.Kind, o.Body) == nil {
			s.st.DropOut(o.Member, o.Kind, o.Tag)
		}
	}
}

func (s *Server) logf(format string, a ...any) {
	if s.cfg.Logf != nil {
		s.cfg.Logf(format, a...)
		return
	}
	log.Printf(format, a...)
}

// runPost runs (outside s.mu) the work queued under it. Call right after
// releasing s.mu, with the list taken under it.
func runPost(fs []func()) {
	for _, f := range fs {
		f()
	}
}

// newCandidate signs a head over the target state's log and the server's
// chain as it is now (P6-3), at now. Call with s.mu held.
func (s *Server) newCandidate(now time.Time) {
	st := s.target()
	h := teamlog.TreeHead{
		TeamID: st.TeamID, GenesisHash: st.GenesisHash,
		Size: st.Seq, Root: merkle.Root(s.leaves[:st.Seq]), Time: now.Unix(),
		Chains: []chain.Ref{s.chainRef()},
	}
	body := h.Marshal()
	s.cand = &candidate{
		ch:    teamlog.CoSigned{Head: h, Server: wire.Sign(s.cfg.NodeKey, teamlog.HeadDomain, body)},
		body:  body,
		state: st,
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
		// Until now the outgoing witnesses could fetch the current knock
		// key (R30); a witness left the set, so rotate it again, as for a
		// removal. The due time is on disk before the head is, or the head
		// is not published; a crash in between costs at most an extra
		// rotation (and load's check covers a lost record).
		if lostWitness(s.pub, c.state) {
			if err := s.scheduleRotation(now.Add(RemovalBatch)); err != nil {
				return false, err
			}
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

// Tick runs the timers once, now (Serve runs them every TickInterval):
// for tests and for operators who changed the clock.
func (s *Server) Tick() { s.tick(s.now()) }

// tick runs the timers at now: knock rotation (every 30 days, and after a
// removal), dropping lapsed knock keys, the alert batch (one per
// AlertBatchInterval, batch.go: its root built first, with s.mu released
// while it hashes, prebuildAlertBatch) and head republication (R18). It also
// alerts on the sources due in rule 5's table: taken under refMu
// before s.mu, so the table is never walked under s.mu, and those the
// tick's alert budget did not reach are put back after (flushRefusals).
func (s *Server) tick(now time.Time) {
	due, lost := s.takeRefusals()
	s.mu.Lock()
	var pre *builtBatch
	if s.cur != nil {
		pre = s.prebuildAlertBatch(now) // releases s.mu while it hashes
	}
	s.tickLocked(now, pre)
	if now.Sub(s.srcPruned) >= time.Hour || now.Before(s.srcPruned) {
		s.pruneSourceKeys(now)
		s.srcPruned = now
	}
	left := s.flushRefusals(now, due, lost)
	post := s.post
	s.post = nil
	s.mu.Unlock()
	runPost(post)
	s.returnRefusals(left)
}

// pre is the alert batch's root built without s.mu (prebuildAlertBatch),
// or nil.
func (s *Server) tickLocked(now time.Time, pre *builtBatch) {
	if s.cur == nil {
		return
	}
	s.pruneDetect(now)
	s.retryOutbox()
	s.planReshare(now) // retries a job change that failed
	s.dropStaleGrants(now)
	s.tickGroups(now)          // group key attempts: abandon, complete, orphaned grants (P3-9, P3-19)
	s.completeReady(now)       // a completion a crash or a full notice queue interrupted
	s.tickAlertBatch(now, pre) // before a new candidate, which then covers it
	cur := s.knock[len(s.knock)-1]
	if !now.Before(time.Unix(cur.Created, 0).Add(KnockRotation)) || (!s.rotateDue.IsZero() && !now.Before(s.rotateDue)) {
		s.rotateKnock(now) // on failure, retried at the next tick
	} else {
		s.pruneKnock(now)
	}
	if s.cand != nil && len(s.cand.ch.Witnesses) > 0 {
		s.tryPublish(now) // a quorum whose publication failed (a rotate-due write); retried here
	}
	stale := func(t int64) bool { return !now.Before(time.Unix(t, 0).Add(s.headInterval())) }
	if s.published == nil || s.published.Head.Size != s.cur.Seq || stale(s.published.Head.Time) {
		if s.cand == nil || s.cand.state != s.target() || stale(s.cand.ch.Head.Time) {
			s.newCandidate(now)
		}
	}
	// Invites expire: their knock keys leave the listener, and their
	// files (sealed keys included) go once nothing needs them.
	_ = s.st.PruneInvites(now, InviteKeyLife) // retried at the next tick
	s.publishKeys(now)
	s.refreshView()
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
	knockID      [32]byte
	inviteDone   bool // the member's invite key was checked for retirement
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
		proto.TypePropose: true, proto.TypePending: true, proto.TypeCoSignEntry: true, proto.TypeListItems: true,
		proto.TypeInviteCancel: true, proto.TypeGetShare: true, proto.TypeGetGrant: true, proto.TypePendingGrants: true,
		proto.TypeReshareJobs: true, proto.TypePostSubShares: true, proto.TypeGetSubShares: true, proto.TypePostShare: true,
		proto.TypeGroupGrants: true, proto.TypeGetGroupKey: true, proto.TypeGroupJobs: true, proto.TypePutGroupKey: true,
		proto.TypePutGroupWraps: true, proto.TypePutRewraps: true, proto.TypeChainProofs: true,
		proto.TypePostSetting: true, proto.TypeSettings: true, proto.TypeDeny: true, proto.TypeReportBad: true,
		proto.TypeRotateList: true, proto.TypeChainRecords: true,
	},
	classWitness: {
		proto.TypeGetLog: true, proto.TypeGetHead: true, proto.TypeGetProofs: true, proto.TypeCoSign: true,
		proto.TypeKnockKey: true, proto.TypeAlarm: true, proto.TypeChainProofs: true,
	},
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
	post, job := s.post, s.job
	s.post, s.job = nil, nil
	s.mu.Unlock()
	runPost(post)
	if job != nil { // a response computed without s.mu (GetProofs, ChainProofs)
		resp, perr := job()
		if perr != nil {
			return proto.TypeError, perr.Marshal(), keep
		}
		return proto.Resp(typ), resp, keep
	}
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
	if cls == classMember && !ss.inviteDone {
		ss.inviteDone = true
		s.retireInviteKey(ss, now)
	}
	var resp []byte
	var perr *proto.Error
	switch typ {
	case proto.TypeBootstrap:
		perr = s.bootstrap(ss, body)
	case proto.TypeAppendLog:
		resp, perr = s.appendLog(body, now)
	case proto.TypeGetLog:
		resp, perr = s.getLog(ss, body)
	case proto.TypeGetHead:
		resp = proto.Heads{Published: s.published, Candidate: s.candidateHead()}.Marshal()
	case proto.TypeGetProofs:
		s.job, perr = s.getProofs(ss, body)
	case proto.TypeChainProofs:
		s.job, perr = s.chainProofs(ss, body)
	case proto.TypeChainRecords:
		s.job, perr = s.chainRecords(ss, body)
	case proto.TypeSync:
		resp, perr = s.sync(ss, body)
	case proto.TypePutVersion:
		resp, perr = s.putVersion(ss, body, now)
	case proto.TypeGetVersion:
		resp, perr = s.getVersion(ss, body, now)
	case proto.TypeGetShare:
		resp, perr = s.getShare(ss, body)
	case proto.TypePostRequest:
		perr = s.postRequest(ss, body, now)
	case proto.TypePostApproval:
		perr = s.postApproval(ss, body, now)
	case proto.TypeRevoke:
		perr = s.revoke(ss, body)
	case proto.TypeFetchW:
		resp, perr = s.fetchW(ss, body, now)
	case proto.TypePostAudit:
		resp, perr = s.postAudit(ss, body)
	case proto.TypeInvite:
		perr = s.invite(ss, body, now)
	case proto.TypeInviteCancel:
		perr = s.inviteCancel(ss, body, now)
	case proto.TypeJoinRequest:
		perr = s.joinRequest(ss, body, now)
	case proto.TypeCoSign:
		resp, perr = s.coSign(ss, body, now)
	case proto.TypeKnockKey:
		resp, perr = s.knockKey(ss)
	case proto.TypeMailAck:
		perr = s.mailAck(ss, body)
	case proto.TypeAlarm:
		perr = s.alarm(ss, body)
	case proto.TypePropose:
		resp, perr = s.propose(ss, body, now)
	case proto.TypePending:
		resp, perr = s.pending(ss, now)
	case proto.TypeCoSignEntry:
		resp, perr = s.coSignEntry(ss, body, now)
	case proto.TypeListItems:
		resp, perr = s.listItems(ss, body)
	case proto.TypeGetGrant:
		resp, perr = s.getGrant(ss, body, now)
	case proto.TypePendingGrants:
		resp = s.pendingGrants(ss, now)
	case proto.TypeReshareJobs:
		resp = s.reshareJobs(ss)
	case proto.TypePostSubShares:
		perr = s.postSubShares(ss, body)
	case proto.TypeGetSubShares:
		resp, perr = s.getSubShares(ss, body)
	case proto.TypePostShare:
		perr = s.postShare(ss, body, now)
	case proto.TypeGroupGrants:
		resp, perr = s.groupGrants(ss, body, now)
	case proto.TypeGetGroupKey:
		resp, perr = s.getGroupKey(ss, body)
	case proto.TypeGroupJobs:
		resp, perr = s.groupJobs(ss, now)
	case proto.TypePutGroupKey:
		perr = s.putGroupKey(ss, body, now)
	case proto.TypePutGroupWraps:
		perr = s.putGroupWraps(ss, body, now)
	case proto.TypePutRewraps:
		perr = s.putRewraps(ss, body, now)
	case proto.TypePostSetting:
		resp, perr = s.postSetting(ss, body, now)
	case proto.TypeSettings:
		resp, perr = s.settings(ss, body, now)
	case proto.TypeDeny:
		perr = s.deny(ss, body, now)
	case proto.TypeReportBad:
		perr = s.reportBad(ss, body, now)
	case proto.TypeRotateList:
		resp, perr = s.rotateList(ss, body, now)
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
	ss.knockID = c.KnockID()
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
