package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/team/client"
	"coffer/internal/vault"
)

// Defaults for the zero values of the corresponding Server fields.
const (
	DefaultIdleTimeout = 8 * time.Hour
	DefaultConnTimeout = 2 * time.Minute
	DefaultMaxConns    = 32

	DefaultSSHMaxConns       = 64
	DefaultSSHRequestTimeout = 5 * time.Minute
)

// Service is an additional endpoint run alongside the control socket for
// the lifetime of Serve. It must use Server.Use for every secret it needs,
// so policy, audit and locking apply. (The SSH agent is built in: see the
// SSH* fields.)
type Service interface {
	Serve(ctx context.Context, s *Server) error
}

// Server is the agent daemon. Exported fields are configuration, set before
// Serve; zero values take defaults from package store.
//
// The daemon also serves the SSH agent protocol from the vault's ssh-key
// items (package sshagent). It is on by default for the production
// configuration: when neither Socket nor Listener is set, SSHSocket defaults
// to store.SSHSocketPath() unless NoSSH is set. A caller that sets Socket or
// Listener (tests, custom setups) gets an SSH agent only if it sets
// SSHSocket or SSHListener itself.
type Server struct {
	Vault    string       // vault file; default store.VaultPath()
	Log      string       // audit log; default "audit.log" next to Vault
	Socket   string       // ipc endpoint name; default store.SocketPath()
	Listener net.Listener // optional pre-made listener (tests); else ipc.Listen(Socket)
	Backend  hw.Backend   // device backend for unlock
	Presence hw.Presence  // presence prompts (policy gate, key-management ops)
	Counter  hw.Counter   // rollback counter
	// AppVerifier (optional, tests) replaces the desktop app identity check
	// of desktop spec §10.8 (verifyApp): nil for the real check. It gets a
	// peer's executable path and returns nil only for the installed app.
	AppVerifier func(exe string) error

	// attachMu guards attachedApps: the connections that passed the app
	// identity check and made a ui-events call (ruling P2-5).
	attachMu     sync.Mutex
	attachedApps int
	// holdMu guards holds: SSH and git requests held for the app, by
	// request id (appunlock.go). Never taken before s.mu.
	holdMu sync.Mutex
	holds  map[string]*hold
	// Events (optional) delivers OS lock events: on hw.EventScreenLock or
	// hw.EventSleep the vault is locked (keyed lock event, Method = the
	// event). Notes and PresenceName describe the hardware selection for
	// status and the unlock audit entry.
	Events       hw.Events
	Notes        []string
	PresenceName string
	// EnrollPIN (optional) enrolls or replaces the presence PIN
	// (device-pin; Linux with a TPM). It may zero pin (it consumes it).
	EnrollPIN   func(pin []byte) error
	IdleTimeout time.Duration // idle re-lock; default DefaultIdleTimeout
	ConnTimeout time.Duration // max wait for a request line / response write; default DefaultConnTimeout
	MaxConns    int           // concurrent control connections (SSH ones not counted); default DefaultMaxConns
	Services    []Service

	// SSH agent endpoint: SSHListener if set, else ipc.Listen(SSHSocket).
	SSHSocket         string
	SSHListener       net.Listener
	NoSSH             bool          // no SSH agent, even with the production defaults
	NoSSHReason       string        // why SSH is off, reported by status (e.g. "disabled (--no-ssh)")
	SSHMaxConns       int           // concurrent SSH agent connections; default DefaultSSHMaxConns
	SSHRequestTimeout time.Duration // max time per SSH request incl. its prompt; default DefaultSSHRequestTimeout

	// LockKDF is the Argon2id parameters of new item locks; zero:
	// vault.DefaultLockKDF() (tests and e2e set cheaper ones). A request
	// never chooses them.
	LockKDF vault.LockKDF

	gate *policy.Gate
	idle *time.Timer

	// unlockMu serialises unlock attempts (held across vault.Open).
	unlockMu sync.Mutex
	// pinMu serialises device-pin requests (held for the whole request).
	pinMu sync.Mutex
	// afterPINVerify (tests) runs between device-pin's passphrase check
	// and its enrollment.
	afterPINVerify func()
	// afterAuthorize (tests) runs in use between the authorisation and the
	// re-check under s.mu.
	afterAuthorize func()
	// beforeKeyOp, afterRotateSave and logHandoverErr (tests): run under
	// s.mu with the request's ctx before a key operation starts, after
	// rotate-recovery's first Save, and in rotateLogKey (an error fails
	// the hand-off).
	beforeKeyOp     func(ctx context.Context)
	afterRotateSave func(ctx context.Context)
	logHandoverErr  func() error
	// afterResponse (tests) sees each response after serveConn wrote it
	// and wiped its Secret.
	afterResponse func(Response)
	// stopped is closed once the work a stopped Serve may leave running
	// (final audit writes past their bounded wait, or an operation stuck
	// in file I/O) has ended and the audit log is closed (WaitStopped).
	stopped chan struct{}
	// mu serialises all vault and audit-log mutations. It is not held across
	// presence prompts, unlock's vault.Open and audit-log open, passwd's
	// PreparePassphrase (backend secret + KDF), or whole-log reads
	// (item-history, audit-verify: withLogRead); those re-check epoch,
	// lockEvents or closes afterwards. It IS held across the audit-log
	// writes and vault Saves of audited operations, which a slow or hostile
	// filesystem can stall: so a lock (screen lock, sleep, idle, `coffer
	// lock`, shutdown) never waits for it to wipe the secrets (wipe.go),
	// only, if at all, to record the lock. Take it with lockMu.
	mu      sync.Mutex
	v       *vault.Vault // nil while locked
	vaultID []byte       // authenticated id of the unlocked vault
	log     *audit.Log   // nil until first needed
	epoch   uint64       // bumped on every unlock and lock
	// lockEvents counts OS lock events (and the loss of their stream),
	// user lock and shutdown requests, locked or not: an unlock that was
	// under way when one arrived is refused (final-review M2, B-09).
	// Atomic, and bumped BEFORE taking s.mu by `lock`, lock events,
	// events-lost, shutdown and the end of Serve, so an unlock under way
	// sees it at once, and its log open, which runs without s.mu, stops at
	// its next read. (Idle locking does not bump it: it fires only once a
	// vault is installed; the unlock that installed it, if still under way,
	// sees its vault wiped.)
	lockEvents atomic.Uint64
	// closes counts vault closes (closeVault; written under s.mu): a
	// whole-log read that runs without s.mu stops at its next read once
	// it changes, and its answer is ErrLocked.
	closes atomic.Uint64
	// lastUse is the wall time (UnixNano) of the last use of the unlocked
	// vault: written under s.mu, read by the idle timer without it.
	lastUse atomic.Int64
	// installed is s.v, readable without s.mu (idle timer, wipeOutside):
	// set by attach, cleared by closeVault, both under s.mu.
	installed atomic.Pointer[vault.Vault]
	// unlocking is set by attach until the unlock that installed the
	// vault ends (unlockDone): the idle clock starts only then, so an
	// unlock's own audit write under s.mu is not cut short by a short idle
	// timeout (F-3). Until then the idle timer holds the unlock itself to
	// unlockBy (F-5). Set before installed, so an idle timer that sees the
	// vault installed sees this too.
	unlocking atomic.Bool
	// unlockBy is the wall time (UnixNano) by which an unlock under way
	// must end, set by attach (before unlocking) and by nothing else, so
	// no activity extends it: past it the idle timer wipes the vault.
	unlockBy atomic.Int64
	// unlockBound (tests; 0: defaultUnlockBound) is the time an unlock has
	// from attach to its end, whatever IdleTimeout is (F-9).
	unlockBound time.Duration
	// beforeIdleRearm (tests) runs in idleCheck just before it sets the
	// timer again for a vault used since.
	beforeIdleRearm func()
	// wipe holds every secret a lock wipes without s.mu (wipe.go).
	wipe wipeSet
	// settling: the settler (settle) is running.
	settling atomic.Bool
	// pendingMove (s.mu): the agent's record of a quarantine move whose
	// fresh log was not anchored (auditlog.go moveRecord).
	pendingMove *moveRecord
	// logReadMu is held (TryLock, never waited for) by the one whole-log
	// read that may run at a time; see withLogRead.
	logReadMu sync.Mutex
	// logOpening is non-nil while an unlock opens the audit log without
	// s.mu (s.log is nil then), and closed when that is over; meanwhile
	// appendLocked queues its events in pendingLocked (at most
	// maxPendingLocked; pendingDropped counts the rest), and the unlock
	// writes them once the log is open. s.mu.
	logOpening     chan struct{}
	pendingLocked  []audit.Event
	pendingDropped int
	// missedQuarantine lists the logs that refused unlocks moved aside
	// (the move is not undone): the next successful unlock reports them,
	// so no notice is lost; each is also written to agent.log at once. At
	// most maxMissedQuarantine are kept (the oldest go). s.mu.
	missedQuarantine []string

	connMu sync.Mutex
	conns  map[net.Conn]bool // value: SSH agent connection
	sshN   int               // SSH agent connections in conns

	refusals     refusalState     // rate limiter for unkeyed refusal events (s.mu)
	refusalClock func() time.Time // tests; nil: wall clock

	// Item locks (itemlock.go). lockFails counts failed lock passwords per
	// item id (s.mu); it is reset by an unlock with the passphrase
	// (attach). lockKDFMu lets one item-lock derivation run at a time.
	// Lock order: lockKDFMu before s.mu; never acquire lockKDFMu while
	// holding s.mu, and never hold s.mu across a derivation.
	lockFails      map[string]*lockFail
	lockKDFMu      sync.Mutex
	lockNow        func() time.Time // tests; nil: wall clock
	lockDeriveHook func()           // tests: runs under lockKDFMu (no s.mu) before each derivation
	// lockAfterDeriveHook (tests) runs under lockKDFMu (no s.mu) once
	// RevealLocked or a Prepare* has returned, before the outcome is checked.
	lockAfterDeriveHook func()
	totpNow             func() time.Time // tests; nil: wall clock
	// beforeAppend (tests) runs before each keyed append; an error fails
	// the append as a failed write would.
	beforeAppend func(audit.Event) error
	// afterUnlockEntry (tests) runs in unlock, s.mu held, once its audit
	// entry is written.
	afterUnlockEntry func()
	// afterLogSnapshot (tests) runs when a whole-log read (item-history,
	// audit-verify) has taken its snapshot, before it reads.
	afterLogSnapshot func()
	// beforeOpenLog (tests) runs in unlock before the audit log is opened.
	beforeOpenLog func()
	// beforeLockCommit (tests) runs before a lock writes its sealed
	// entries, in the writing goroutine (no s.mu).
	beforeLockCommit func()
	// beforePINEnroll (tests) runs in device-pin with s.mu held, just
	// before the last check ahead of EnrollPIN.
	beforePINEnroll func()
	// secretCopied (tests) sees every private copy of a request's secret
	// (withSecret), to check none outlives its step.
	secretCopied func([]byte)
	// changePrepared (tests) sees an item change mutateLocked prepared,
	// once it is registered for a lock to wipe.
	changePrepared func(*vault.Vault, *vault.Change)

	// TeamSyncInterval is how often an unlocked agent syncs its team (0:
	// DefaultTeamSyncInterval; negative: never in the background, nor at
	// unlock).
	TeamSyncInterval time.Duration
	// team is the team session of the unlocked vault (team.go); s.mu.
	team *teamSession
	// teamDial and teamNow (tests) replace the team client's dialer and
	// wall clock; teamCallHook (tests) runs before team-get's network
	// call, without s.mu.
	teamDial     client.DialFunc
	teamNow      func() time.Time
	teamJoinPoll time.Duration // team-join-wait's poll interval (0: DefaultJoinPoll)
	teamCallHook func(op string)
	// teamUseHook (tests; s.mu) runs once team-get's background PostAudit
	// and the persist of its receipt are done, whatever their outcome.
	teamUseHook func()

	stop        context.CancelFunc // ends Serve (shutdown op); set before the first Accept
	sshEndpoint string             // address of the SSH agent listener; "" when SSH is off
	ui          uiRing             // UI events for the desktop app's long poll (own mutex)
	stopping    bool               // shutdown requested: the audit log stays closed (s.mu)
}

// listen opens an ipc endpoint (a variable so tests can observe the order).
var listen = ipc.Listen

// Serve runs the agent until ctx is done, then locks the vault (keyed lock
// event) and returns nil. The vault key material lives in a secmem.Lock'ed
// buffer inside vault.Vault. secmem.DisableCoreDumps runs first; what it
// achieves differs per OS (known-limitations §6): Linux marks the process
// non-dumpable, macOS sets the core size limit to 0, and Windows only
// suppresses the crash dialog (locked buffers are excluded from WER dumps;
// a debugger or a dump taken by the same user still sees all memory).
func (s *Server) Serve(ctx context.Context) error {
	secmem.DisableCoreDumps()
	stopped := make(chan struct{})
	s.stopped = stopped
	opened := false // the audit log may be open: stopped is closed by the shutdown below
	defer func() {
		if !opened {
			close(stopped)
		}
	}()
	if err := s.defaults(); err != nil {
		return err
	}
	// The SSH endpoint is decided first: if it is taken, Serve fails before
	// the control endpoint ever exists, so no client can connect to an
	// agent that is about to go away (an auto-started agent then restarts
	// without SSH and the client's dial loop reaches that one).
	sshL, err := s.listenSSH()
	if err != nil {
		return err
	}
	l := s.Listener
	if l == nil {
		if l, err = listen(s.Socket); err != nil {
			if sshL != nil && s.SSHListener == nil {
				sshL.Close()
			}
			return err
		}
	}
	if sshL != nil {
		s.sshEndpoint = sshL.Addr().String()
	}
	opened = true
	s.gate = policy.New(s.Presence, wallNow)
	s.conns = map[net.Conn]bool{}
	s.idle = time.AfterFunc(time.Hour, s.idleCheck)
	s.idle.Stop()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.stop = cancel
	var svcErr error
	var svcOnce sync.Once
	var wg sync.WaitGroup
	for _, svc := range s.Services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := svc.Serve(ctx, s); err != nil && ctx.Err() == nil {
				svcOnce.Do(func() { svcErr = err })
				cancel()
			}
		}()
	}
	if sshL != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveSSH(ctx, sshL, &wg)
		}()
	}
	if s.Events != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.watchEvents(ctx)
		}()
	}
	go func() {
		<-ctx.Done()
		l.Close()
		if sshL != nil {
			sshL.Close()
		}
		s.connMu.Lock()
		for c := range s.conns {
			c.Close()
		}
		s.connMu.Unlock()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				break
			}
			time.Sleep(50 * time.Millisecond) // transient (e.g. pipe instance creation)
			continue
		}
		if !s.track(ctx, c, false) {
			c.Close() // over MaxConns or shutting down
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.serveConn(ctx, c)
		}()
	}
	cancel()
	s.lockEvents.Add(1) // an unlock under way stops, its log open too
	// Wipe first; every wait after it is bounded (an operation may be
	// stuck in file I/O).
	s.lockAll("shutdown", nil, false)
	if !waitWithin(&wg, shutdownWait) {
		log.Printf("coffer agent: shutdown: some connections did not end within %s", shutdownWait)
	}
	s.idle.Stop()
	if !s.lockMuWithin(shutdownWait) {
		s.wipe.all(nil) // again: an unlock may have finished meanwhile
		log.Printf("coffer agent: shutdown: the agent is busy (file I/O not returning); the secrets were wiped, " +
			"the audit log may lack the shutdown entry")
		// When the stuck operation ends, nothing else would close the
		// audit log (it stays open in a process that lives on, e.g. one
		// that embeds the agent): close it then, and drop late writes.
		go func() {
			s.lockMu()
			defer s.mu.Unlock()
			s.stopping = true
			if s.log != nil {
				s.log.Close()
				s.log = nil
			}
			close(stopped)
		}()
		return svcErr
	}
	s.lockLocked("shutdown", nil) // first, before any write; a no-op if lockAll locked already
	s.finishBounded("service stop", func() {
		s.recordWipesLocked()
		s.flushRefusals()
		s.stopping = true // late writes (a settler) are dropped, reported
		if s.log != nil {
			s.log.Close()
			s.log = nil
		}
		close(stopped)
	})
	return svcErr
}

// WaitStopped waits, at most d, after Serve has returned, for the work
// Serve does not wait for: its final audit writes past their bounded
// wait, or an operation stuck in file I/O. When it reports true that work
// has ended and the audit log is closed. A caller that removes the data
// directory right after Serve (tests; on Windows an open file cannot be
// deleted) waits here. Serve itself never waits: a hung write must not
// keep the agent from stopping.
func (s *Server) WaitStopped(d time.Duration) bool {
	if s.stopped == nil {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.stopped:
		return true
	case <-t.C:
		return false
	}
}

func (s *Server) defaults() error {
	var err error
	if s.Vault == "" {
		if s.Vault, err = store.VaultPath(); err != nil {
			return err
		}
	}
	if s.Log == "" {
		s.Log = filepath.Join(filepath.Dir(s.Vault), "audit.log")
	}
	if s.Socket == "" && s.Listener == nil {
		if s.Socket, err = store.SocketPath(); err != nil {
			return err
		}
		if !s.NoSSH && s.SSHSocket == "" && s.SSHListener == nil {
			if s.SSHSocket, err = store.SSHSocketPath(); err != nil {
				return err
			}
		}
	}
	if s.SSHMaxConns <= 0 {
		s.SSHMaxConns = DefaultSSHMaxConns
	}
	if s.SSHRequestTimeout <= 0 {
		s.SSHRequestTimeout = DefaultSSHRequestTimeout
	}
	if s.IdleTimeout <= 0 {
		s.IdleTimeout = DefaultIdleTimeout
	}
	if s.ConnTimeout <= 0 {
		s.ConnTimeout = DefaultConnTimeout
	}
	if s.MaxConns <= 0 {
		s.MaxConns = DefaultMaxConns
	}
	if s.Backend == nil || s.Presence == nil || s.Counter == nil {
		return errors.New("agent: Backend, Presence and Counter are required")
	}
	return nil
}

// watchEvents locks the vault on every OS lock event until ctx ends or
// the event source closes. A source that closes while the agent runs
// (its watcher failed, or another process on the desktop closed the
// Windows watcher window) fails closed: see eventsLost.
func (s *Server) watchEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-s.Events:
			if !ok {
				if ctx.Err() == nil {
					s.eventsLost()
				}
				return
			}
			if ev != hw.EventScreenLock && ev != hw.EventSleep {
				continue
			}
			s.lockEvents.Add(1) // first: an unlock under way sees it at once
			s.lockAll(ev, nil, false)
		}
	}
}

// eventsLostNote is the status note and unlock-entry fallback once the
// lock-event watcher has stopped.
const eventsLostNote = "lock events: not watched any more (the OS lock-event watcher stopped); the vault is not " +
	"locked on screen lock or sleep until the agent is restarted (`coffer agent stop`)"

// eventsLost handles the end of the lock-event stream while the agent
// runs (final-review I1): the vault is locked with a keyed lock entry
// "lock-events-lost" (an unkeyed one if it is locked already), and the
// loss is noted for `coffer status` and every later unlock entry, so
// screen lock and sleep never silently stop locking the vault.
func (s *Server) eventsLost() {
	s.lockEvents.Add(1) // first: an unlock under way sees it at once
	unlocked := s.installed.Load() != nil
	s.lockAll("lock-events-lost", nil, false) // wipes at once, s.mu free or not
	// After the wipe: writing agent.log is file I/O.
	log.Printf("coffer agent: the OS lock-event watcher stopped; the vault was locked. %s", eventsLostNote)
	s.lockMu()
	defer s.mu.Unlock()
	s.Notes = append(slices.Clip(s.Notes), eventsLostNote)
	if unlocked {
		return
	}
	if _, err := os.Stat(s.Vault); err == nil {
		e := event(audit.KindLock, nil)
		e.Method = "lock-events-lost (vault already locked)"
		s.appendLocked(e)
	}
}

// ---- state helpers (callers hold s.mu) ----

// wallNow is the wall clock without its monotonic reading: Go's monotonic
// clock (and its timers) stop during suspend on Linux and macOS, so idle
// and grace expiry compare wall-clock times (B-14).
func wallNow() time.Time { return time.Now().Round(0) }

func (s *Server) touchLocked() { s.lastUse.Store(wallNow().UnixNano()) }

// lastUseTime returns lastUse as a wall time.
func (s *Server) lastUseTime() time.Time { return time.Unix(0, s.lastUse.Load()) }

// defaultUnlockBound is unlockBound's default.
const defaultUnlockBound = time.Minute

// unlockOverran is the lock entry's reason for a vault wiped because the
// unlock that installed it passed its bound (F-9).
const unlockOverran = "unlock did not finish in time"

// idleCheck is the idle timer: it decides without s.mu (installed,
// lastUse, unlocking and unlockBy are atomic) and locks through lockAll,
// so an operation stuck in file I/O cannot keep the vault unlocked past
// its idle timeout, nor an unlock stuck in its own writes past unlockBy
// (unlockBound after the vault was installed, F-5, F-9).
func (s *Server) idleCheck() {
	v := s.installed.Load()
	if v == nil {
		return
	}
	reason := "idle"
	if s.unlocking.Load() {
		if v.Wiped() {
			return // a lock wiped it already; the unlock closes it when it ends
		}
		if left := time.Unix(0, s.unlockBy.Load()).Sub(wallNow()); left > 0 {
			s.idle.Reset(left)
			if !s.unlocking.Load() {
				// The unlock ended meanwhile and this Reset may have
				// replaced its idle timer: decide again.
				s.idle.Reset(0)
			}
			return
		}
		reason = unlockOverran // it holds s.mu: lockAll wipes at once, out of band
	} else if left := s.IdleTimeout - wallNow().Sub(s.lastUseTime()); left > 0 {
		if s.beforeIdleRearm != nil {
			s.beforeIdleRearm()
		}
		s.idle.Reset(left)
		if s.unlocking.Load() {
			// The vault was locked and a new unlock installed one
			// meanwhile: this Reset may have replaced the unlock's bound
			// with the longer idle timeout. Decide again. (attach sets
			// unlocking before its own Reset, so one not seen here sets
			// the timer after this.)
			s.idle.Reset(0)
		}
		return
	}
	if f := idleDecided.Load(); f != nil {
		(*f)()
	}
	if reason == unlockOverran && !s.unlocking.Load() {
		s.idle.Reset(0) // it has just ended: the idle timeout decides
		return
	}
	s.lockAll(reason, nil, true)
}

// idleDecided (tests), when set, runs when the idle timer has decided to
// lock. Atomic: the idle timer's goroutine reads it while a test sets it.
var idleDecided atomic.Pointer[func()]

// expireIdleLocked locks the vault if its idle timeout has passed by the
// wall clock; s.mu held. Called at the start of every request that uses
// the vault, as the idle timer may fire late after a suspend.
func (s *Server) expireIdleLocked() {
	if s.v != nil && wallNow().Sub(s.lastUseTime()) >= s.IdleTimeout {
		s.lockLocked("idle", nil)
	}
}

func event(kind string, r *policy.Requester) audit.Event {
	e := audit.Event{Kind: kind}
	if r != nil {
		e.Requester, e.PID = displayExe(*r), r.PID
	}
	return e
}

func displayExe(r policy.Requester) string {
	if r.Exe == "" {
		return fmt.Sprintf("unknown executable (pid %d)", r.PID)
	}
	return r.Exe
}

// appendKeyed writes e under the current log key, then anchors it in the
// vault header and saves, as one unit under s.mu. The entry is MAC'd and
// the key copy wiped before any file I/O; a lock during the I/O wipes the
// vault (wipe.go), and the anchor and Save then fail closed.
func (s *Server) appendKeyed(e audit.Event) error {
	if s.beforeAppend != nil {
		if err := s.beforeAppend(e); err != nil {
			return fmt.Errorf("agent: audit: %w", err)
		}
	}
	key := s.v.LogKey()
	if key == nil {
		return fmt.Errorf("agent: audit: %w", vault.ErrClosed) // wiped
	}
	p, err := s.log.Prepare(key, e)
	secmem.Wipe(key)
	if err != nil {
		return fmt.Errorf("agent: audit: %w", err)
	}
	seq, mac, err := s.log.Commit(p)
	if err != nil {
		return fmt.Errorf("agent: audit: %w", err)
	}
	if err := s.v.SetLogHead(seq, mac); err != nil {
		return err
	}
	return saveVault(s.v)
}

// maxPendingLocked bounds the events queued while an unlock opens the log
// (refusals are rate limited already, so this is rarely reached).
const maxPendingLocked = 1024

// appendLocked records e unkeyed (vault locked). Best effort: if the log
// cannot be opened it is left alone (quarantine needs the key: unlock does
// it) and the event is dropped. While an unlock opens the log (without
// s.mu) the event is queued; the unlock writes it.
func (s *Server) appendLocked(e audit.Event) {
	if s.stopping {
		auditDropped(e, errors.New("agent shutting down"))
		return
	}
	if s.logOpening != nil {
		if len(s.pendingLocked) < maxPendingLocked {
			s.pendingLocked = append(s.pendingLocked, e)
		} else {
			s.pendingDropped++
			auditDropped(e, errors.New("too many events while the log was being opened"))
		}
		return
	}
	s.writeLocked(e)
}

// openTailHook (tests), when set, replaces audit.OpenTail in openTailLog.
// Atomic: a shutdown's bounded writes go on in the background (see
// finishBounded) and may read it while a test restores it.
var openTailHook atomic.Pointer[func(string, []byte) (*audit.Log, error)]

// openTailLog opens the log for locked-time appends.
func openTailLog(p string, id []byte) (*audit.Log, error) {
	if f := openTailHook.Load(); f != nil {
		return (*f)(p, id)
	}
	return audit.OpenTail(p, id)
}

// writeLocked is appendLocked without the shutdown and log-open checks.
// It reports whether the log could be opened. With no log open it opens
// one at its tail only (audit.OpenTail): it runs under s.mu, so it must
// never read the whole log. Nor does it read the vault file: a FIFO or a
// huge file at the vault path would stall s.mu. It only checks that a
// vault exists (Stat opens nothing), and the tail-only Log needs no vault
// id: it takes unkeyed entries only. The next unlock checks the whole log.
func (s *Server) writeLocked(e audit.Event) bool {
	if s.log == nil {
		if _, err := os.Stat(s.Vault); err != nil {
			return false // no vault: nothing to audit
		}
		var err error
		if s.log, err = openTailLog(s.Log, nil); err != nil {
			s.log = nil
			auditDropped(e, err)
			return false
		}
	}
	if err := s.log.AppendLocked(e); err != nil {
		auditDropped(e, err)
	}
	return true
}

// auditDropped reports an audit event that could not be written on a path
// that must go on regardless (refusals, lock). Events have no secret fields.
func auditDropped(e audit.Event, err error) {
	log.Printf("coffer agent: audit event %q not recorded: %v", e.Kind, err)
}

// presenceCtx is ctx for a presence prompt: it carries the passphrase
// verifier the terminal presence needs (soft.WithPassphraseVerifier; C-01,
// P3), bound to v, the vault the operation read under s.mu. OS presences
// ignore it.
func (s *Server) presenceCtx(ctx context.Context, v *vault.Vault) context.Context {
	return soft.WithPassphraseVerifier(ctx, func(pass []byte) error {
		return s.verifyPresencePassphrase(v, pass)
	})
}

// verifyPresencePassphrase checks pass, the passphrase just typed at the
// terminal presence, against v for the approval (ruling r4g, P1).
//
// pass goes into a secretBox registered in the wipe set at once (the box
// holds the presence's own buffer, so a lock zeroes that buffer itself);
// no agent lock is waited for with it: v is the operation's snapshot,
// checked against s.installed (no s.mu, which an operation may hold across
// a stuck Save). The vault copies it for the key derivation only, after
// it read its state (VerifyPassphraseFrom), so no copy waits for v.mu or
// crosses a device call. A lock meanwhile fails the approval closed
// (unavailable: the vault was locked). pass is zeroed when this returns.
func (s *Server) verifyPresencePassphrase(v *vault.Vault, pass []byte) error {
	box := &secretBox{b: pass, onCopy: s.secretCopied}
	p := s.wipe.parkBox(box)
	defer func() {
		s.wipe.unpark(p)
		box.wipe()
	}()
	if v == nil || s.installed.Load() != v || v.Wiped() {
		// Locked before the registration (a lock wipes the vaults first,
		// under the wipe set's lock), or another vault since.
		return fmt.Errorf("%w: the vault is locked", hw.ErrUnavailable)
	}
	err := v.VerifyPassphraseFrom(box.passSource())
	var le *hw.LockoutError
	switch {
	case err == nil, errors.Is(err, vault.ErrWrongPassphrase), errors.As(err, &le),
		errors.Is(err, hw.ErrUnavailable), errors.Is(err, hw.ErrDenied):
		return err
	case errors.Is(err, vault.ErrClosed), errors.Is(err, ErrLocked):
		return fmt.Errorf("%w: the vault was locked", hw.ErrUnavailable)
	}
	return fmt.Errorf("%w: cannot check the passphrase: %v", hw.ErrUnavailable, err)
}

// presenceUnavailable reports why a presence prompt could not be shown (the
// cause, e.g. no terminal, is not sent to clients; it goes to the agent's
// stderr: its terminal, or agent.log).
func presenceUnavailable(err error) {
	log.Printf("coffer agent: cannot ask for confirmation: %v. Run `coffer agent` in a terminal window "+
		"and leave it open; prompts appear there", err)
}

// auditBestEffort records e keyed while unlocked, unkeyed while locked,
// reporting (not returning) failures. For refusal and lock paths.
func (s *Server) auditBestEffort(e audit.Event) {
	if s.v == nil {
		s.appendLocked(e)
		return
	}
	if err := s.appendKeyed(e); err != nil {
		auditDropped(e, err)
	}
}

// lockLocked locks with s.mu held: it seals the keyed lock entry (after
// the pending refusal summaries) in memory while the log key exists, then
// wipes every secret (closeVault), and only then writes the entries,
// waiting at most lockWriteDeadline (commitBounded). The vault file is not
// written: the lock entry is anchored in the vault head by the next
// unlock's Seal. Locked already: it still wipes what an unlock under way
// or a whole-log read holds.
func (s *Server) lockLocked(reason string, r *policy.Requester) {
	if s.v == nil {
		s.wipe.all(nil)
		return
	}
	e := event(audit.KindLock, r)
	e.Method = reason
	sums := s.takeRefusalSummaries()
	run, err := s.sealLockRun(sums, e)
	s.closeVault()
	s.endHolds()
	s.ui.emit("locked", nil)
	if err != nil {
		// Written by the settler once s.mu is free, not now: the lock
		// answers without waiting for a write (M-1).
		s.wipe.queue(sums...)
		s.settle()
		auditDropped(e, err)
		return
	}
	s.commitBounded(run, append(sums, e))
}

// discardLocked locks WITHOUT saving: used when an operation failed half
// way, so unsaved in-memory changes (a new passphrase, recovery key or VDK
// the user was told failed) can never reach disk via a later Save.
func (s *Server) discardLocked(op string, r *policy.Requester) {
	if s.v == nil {
		return
	}
	s.closeVault()
	e := event(audit.KindLock, r)
	e.Method = "discarded after failed " + op
	s.appendLocked(e)
}

// closeVault wipes every secret (the vault, an unlock's, log-read key
// copies, parked plaintext) first, then closes the vault. s.mu held: no
// Save of s.v can hold its v.mu meanwhile (they all run under s.mu).
func (s *Server) closeVault() { s.closeVaultKeeping(nil) }

// closeVaultKeeping is closeVault sparing keep (an operation's own close
// that still delivers that secret; wipeSet.allExcept).
func (s *Server) closeVaultKeeping(keep *parked) {
	v := s.v
	s.closes.Add(1) // first: see wipeOutside
	if keep != nil {
		s.wipe.allExcept(keep)
	} else {
		s.wipe.all(nil)
	}
	s.dropTeamLocked() // its secrets were wiped above
	s.installed.Store(nil)
	s.v = nil
	s.vaultID = nil
	s.epoch++
	s.gate.Reset()
	s.idle.Stop()
	v.Close()
	s.wipe.dropVault(v)
}

// openLogUnlocked (re)opens the audit log for the freshly opened vault v
// (see OpenLog) WITHOUT s.mu: the open reads the whole log (twice), and a
// lock request must never wait for that. Called and returning with s.mu
// held, and with logOpening still set: the caller closes v first if the
// unlock is refused, then calls endLogOpen. Meanwhile s.log is nil and
// appendLocked queues events. The open stops at its next read once
// lockEvents moves past lockEvents (a lock, lock event or shutdown
// arrived); the caller then refuses the unlock.
func (s *Server) openLogUnlocked(v *vault.Vault, lockEvents uint64) (quarantined string, err error) {
	if s.log != nil {
		s.log.Close() // reopen: Open re-reads and checks the whole file
		s.log = nil
	}
	s.logOpening = make(chan struct{})
	hook := s.beforeOpenLog
	// The open's copies of the log keys are reachable by a lock (wipe.go)
	// while it reads without s.mu, as v itself is (opUnlock registered it).
	ring := newKeyRing(v.LogKeys())
	s.wipe.addRing(ring)
	pending := s.pendingMove
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	l, quarantined, moved, err := openLog(v, s.Log, func() error {
		if s.lockEvents.Load() != lockEvents {
			return ErrLocked
		}
		return nil
	}, ring, pending)
	ring.wipe()
	s.wipe.dropRing(ring)
	s.lockMu()
	switch {
	case err == nil:
		s.log = l
		s.pendingMove = nil // anchored
	case moved != nil:
		s.pendingMove = moved // moved, not anchored: the next unlock may reuse it
	}
	return quarantined, err
}

// endLogOpen ends the log-open window of openLogUnlocked (s.mu held): it
// writes the events queued meanwhile, unkeyed, then closes the log if the
// agent is shutting down, then lets a waiting shutdown answer. Every step
// is bounded: if the open did not complete, the events go through
// appendLocked's tail-only open (audit.OpenTail), never a whole-log read,
// and once that fails the rest are reported dropped.
func (s *Server) endLogOpen() {
	done := s.logOpening
	s.logOpening = nil
	pending, dropped := s.pendingLocked, s.pendingDropped
	s.pendingLocked, s.pendingDropped = nil, 0
	for i, e := range pending {
		if !s.writeLocked(e) { // also on shutdown: these were queued before it
			dropped += len(pending) - i - 1
			break
		}
	}
	if dropped > 0 {
		log.Printf("coffer agent: %d audit events not recorded while the log was being opened", dropped)
	}
	if s.stopping && s.log != nil {
		s.log.Close()
		s.log = nil
	}
	if done != nil {
		close(done)
	}
}

// attach installs a freshly opened vault whose audit log is open (see
// openLogUnlocked). Until the unlock ends the idle timer holds it to
// unlockBound from now (F-5, F-9); the caller must run unlockDone, which
// starts the idle clock.
func (s *Server) attach(v *vault.Vault) {
	bound := s.unlockBound
	if bound <= 0 {
		bound = defaultUnlockBound
	}
	s.unlockBy.Store(wallNow().Add(bound).UnixNano())
	s.unlocking.Store(true) // before installed: see unlocking
	s.v, s.vaultID = v, v.ID()
	s.installed.Store(v)
	s.lockFails = nil // spec §6: an unlock with the passphrase resets item-lock failures
	s.epoch++
	s.touchLocked()
	s.idle.Reset(bound)
}

// unlockDone ends the unlock that attach began, whether it succeeded or
// not: the idle clock starts now. s.mu held.
func (s *Server) unlockDone() {
	s.touchLocked() // first: a stale timer that fires next sees a fresh lastUse
	s.unlocking.Store(false)
	if s.v != nil {
		s.idle.Reset(s.IdleTimeout)
	}
}

// Use authorises (policy gate, presence) and reveals the Main field of an
// item for requester r, writing an audit event of the given kind
// (audit.KindReveal, audit.KindSSHSign); see useField. The caller must wipe
// the secret. Returns ErrLocked, ErrDenied, ErrPresenceUnavailable or
// vault.ErrNotFound on refusal; nothing is revealed if the audit record
// cannot be written. A reveal of an ssh-key item is an export of its
// private key (policy.ActionExport: never covered by a grace grant, always
// prompted as such); a KindSSHSign use through Use is never graced (it
// carries no session binding: see UseSSHKey).
func (s *Server) Use(ctx context.Context, nameOrID string, r policy.Requester, kind string) (vault.Item, []byte, error) {
	return s.useField(ctx, r, fieldReq{nameOrID: nameOrID, kind: kind}, nil)
}

// SecretCheck consumes a revealed secret before the use is recorded (e.g.
// parse an SSH key, check it, sign). It must not retain secret. On failure
// it returns the audit decision to record (e.g. "key-mismatch") and an error.
type SecretCheck func(secret []byte) (decision string, err error)
