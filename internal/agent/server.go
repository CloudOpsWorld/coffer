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
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/store"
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
	// Events (optional) delivers OS lock events: on hw.EventScreenLock or
	// hw.EventSleep the vault is locked (keyed lock event, Method = the
	// event). Notes and PresenceName describe the hardware selection for
	// status and the unlock audit entry.
	Events       hw.Events
	Notes        []string
	PresenceName string
	// EnrollPIN (optional) enrolls or replaces the presence PIN
	// (device-pin; Linux with a TPM).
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
	// mu serialises all vault and audit-log mutations. It is not held across
	// presence prompts, unlock's vault.Open, or passwd's PreparePassphrase
	// (backend secret + KDF); those re-check epoch afterwards.
	mu      sync.Mutex
	v       *vault.Vault // nil while locked
	vaultID []byte       // authenticated id of the unlocked vault
	log     *audit.Log   // nil until first needed
	epoch   uint64       // bumped on every unlock and lock
	// lockEvents counts OS lock events (and the loss of their stream),
	// user lock and shutdown requests, locked or not: an unlock that was
	// under way when one arrived is refused (final-review M2, B-09).
	lockEvents uint64
	lastUse    time.Time

	connMu sync.Mutex
	conns  map[net.Conn]bool // value: SSH agent connection
	sshN   int               // SSH agent connections in conns

	refusals     refusalState     // rate limiter for unkeyed refusal events (s.mu)
	refusalClock func() time.Time // tests; nil: wall clock

	stop        context.CancelFunc // ends Serve (shutdown op); set before the first Accept
	sshEndpoint string             // address of the SSH agent listener; "" when SSH is off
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
	wg.Wait()
	s.idle.Stop()
	s.mu.Lock()
	s.flushRefusals()
	s.lockLocked("shutdown", nil)
	if s.log != nil {
		s.log.Close()
		s.log = nil
	}
	s.mu.Unlock()
	return svcErr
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
			s.mu.Lock()
			s.lockEvents++
			s.lockLocked(ev, nil)
			s.mu.Unlock()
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
	log.Printf("coffer agent: the OS lock-event watcher stopped; locking the vault. %s", eventsLostNote)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lockEvents++
	s.Notes = append(slices.Clip(s.Notes), eventsLostNote)
	if s.v != nil {
		s.lockLocked("lock-events-lost", nil)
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

func (s *Server) touchLocked() { s.lastUse = wallNow() }

func (s *Server) idleCheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil {
		return
	}
	if left := s.IdleTimeout - wallNow().Sub(s.lastUse); left > 0 {
		s.idle.Reset(left)
		return
	}
	s.lockLocked("idle", nil)
}

// expireIdleLocked locks the vault if its idle timeout has passed by the
// wall clock; s.mu held. Called at the start of every request that uses
// the vault, as the idle timer may fire late after a suspend.
func (s *Server) expireIdleLocked() {
	if s.v != nil && wallNow().Sub(s.lastUse) >= s.IdleTimeout {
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
// vault header and saves, as one unit under s.mu.
func (s *Server) appendKeyed(e audit.Event) error {
	key := s.v.LogKey()
	defer secmem.Wipe(key)
	seq, mac, err := s.log.Append(key, e)
	if err != nil {
		return fmt.Errorf("agent: audit: %w", err)
	}
	if err := s.v.SetLogHead(seq, mac); err != nil {
		return err
	}
	return s.v.Save()
}

// appendLocked records e unkeyed (vault locked). Best effort: if the log
// cannot be opened it is left alone (quarantine needs the key: unlock does
// it) and the event is dropped.
func (s *Server) appendLocked(e audit.Event) {
	if s.stopping {
		auditDropped(e, errors.New("agent shutting down"))
		return
	}
	if s.log == nil {
		b, err := os.ReadFile(s.Vault)
		if err != nil {
			return
		}
		fi, err := vault.InspectFile(b)
		if err != nil {
			return
		}
		if s.log, err = audit.Open(s.Log, fi.VaultID); err != nil {
			s.log = nil
			auditDropped(e, err)
			return
		}
	}
	if err := s.log.AppendLocked(e); err != nil {
		auditDropped(e, err)
	}
}

// auditDropped reports an audit event that could not be written on a path
// that must go on regardless (refusals, lock). Events have no secret fields.
func auditDropped(e audit.Event, err error) {
	log.Printf("coffer agent: audit event %q not recorded: %v", e.Kind, err)
}

// presenceCtx is ctx for a presence prompt: it carries the passphrase
// verifier the terminal presence needs (soft.WithPassphraseVerifier; C-01,
// P3). OS presences ignore it.
func (s *Server) presenceCtx(ctx context.Context) context.Context {
	return soft.WithPassphraseVerifier(ctx, s.verifyPresencePassphrase)
}

// verifyPresencePassphrase checks pass against the open vault for the
// terminal presence. s.mu is taken only to read s.v; the check (KDF,
// device backend) runs without it. Locked or closed meanwhile:
// hw.ErrUnavailable. A wrong passphrase is vault.ErrWrongPassphrase;
// lockout, denial and unavailability pass through; any other failure is
// hw.ErrUnavailable (the prompt cannot be answered).
func (s *Server) verifyPresencePassphrase(pass []byte) error {
	s.mu.Lock()
	v := s.v
	s.mu.Unlock()
	if v == nil {
		return fmt.Errorf("%w: the vault is locked", hw.ErrUnavailable)
	}
	err := v.VerifyPassphrase(pass)
	var le *hw.LockoutError
	switch {
	case err == nil, errors.Is(err, vault.ErrWrongPassphrase), errors.As(err, &le),
		errors.Is(err, hw.ErrUnavailable), errors.Is(err, hw.ErrDenied):
		return err
	case errors.Is(err, vault.ErrClosed):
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

// lockLocked writes a keyed lock event (best effort), then wipes the vault
// keys and resets the policy gate.
func (s *Server) lockLocked(reason string, r *policy.Requester) {
	if s.v == nil {
		return
	}
	s.flushRefusals()
	e := event(audit.KindLock, r)
	e.Method = reason
	s.auditBestEffort(e)
	s.closeVault()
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

func (s *Server) closeVault() {
	s.v.Close()
	s.v = nil
	s.vaultID = nil
	s.epoch++
	s.gate.Reset()
	s.idle.Stop()
}

// attach installs a freshly opened vault: (re)opens the audit log (see
// OpenLog) and arms the idle timer. On error the caller closes v.
func (s *Server) attach(v *vault.Vault) (quarantined string, err error) {
	if s.log != nil {
		s.log.Close() // reopen: Open re-reads and checks the whole file
		s.log = nil
	}
	l, quarantined, err := OpenLog(v, s.Log)
	if err != nil {
		return "", err
	}
	s.log, s.v, s.vaultID = l, v, v.ID()
	s.epoch++
	s.touchLocked()
	s.idle.Reset(s.IdleTimeout)
	return quarantined, nil
}

// Use authorises (policy gate, presence) and reveals one item's secret for
// requester r, writing an audit event of the given kind (audit.KindReveal,
// audit.KindSSHSign). The caller must wipe the secret. Returns ErrLocked,
// ErrDenied, ErrPresenceUnavailable or vault.ErrNotFound on refusal; nothing is revealed if the
// audit record cannot be written. A reveal of an ssh-key item is an export
// of its private key (policy.ActionExport: never covered by a grace grant,
// always prompted as such); a KindSSHSign use through Use is never graced
// (it carries no session binding: see UseSSHKey).
func (s *Server) Use(ctx context.Context, nameOrID string, r policy.Requester, kind string) (vault.Item, []byte, error) {
	return s.use(ctx, nameOrID, r, kind, useSpec{}, nil)
}

// SecretCheck consumes a revealed secret before the use is recorded (e.g.
// parse an SSH key, check it, sign). It must not retain secret. On failure
// it returns the audit decision to record (e.g. "key-mismatch") and an error.
type SecretCheck func(secret []byte) (decision string, err error)

// useSpec is what a caller of use adds to the request.
type useSpec struct {
	keyFP string     // ssh-sign: the key fingerprint, recorded in Key
	use   policy.Use // Action is derived from the kind and item type when empty
	note  string     // appended to the audit Method (e.g. the session binding)
}

// actionFor maps an audit kind and item to the policy action (P4).
func actionFor(kind string, it vault.Item) string {
	switch {
	case kind == audit.KindSSHSign:
		return policy.ActionSign
	case it.Type == vault.TypeSSHKey:
		return policy.ActionExport
	}
	return policy.ActionReveal
}

// use is Use with keyFP recorded in the audit events (ssh-sign). For
// audit.KindSSHSign only ssh-key items are eligible. With check, the secret
// is handed to check (with s.mu held) and wiped, never returned; the allow
// event is written only if check succeeds, a denied event with check's
// decision otherwise.
//
// The gate snapshot is taken under s.mu together with the item read, and
// the item is re-read after the authorisation: an edit or delete landing
// in between aborts with ErrConflict, so a secret is never released under a
// prompt or grant that named an older version (B-07).
func (s *Server) use(ctx context.Context, nameOrID string, r policy.Requester, kind string, spec useSpec, check SecretCheck) (vault.Item, []byte, error) {
	keyFP := spec.keyFP
	s.mu.Lock()
	s.expireIdleLocked()
	if s.v == nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.Decision, e.Method, e.Key = nameOrID, "locked", kind, keyFP
		s.lockedRefusal(e)
		s.mu.Unlock()
		return vault.Item{}, nil, ErrLocked
	}
	if nameOrID == "" { // the SSH agent audits locked attempts with ""; never resolve it
		s.mu.Unlock()
		return vault.Item{}, nil, vault.ErrNotFound
	}
	v, epoch := s.v, s.epoch
	s.touchLocked()
	it, err := v.Get(nameOrID)
	if err == nil && kind == audit.KindSSHSign && it.Type != vault.TypeSSHKey {
		err = vault.ErrNotFound
	}
	if err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			s.refusedUnprompted(r, "not-found", kind, nameOrID, nil) // probing is on record (B-08)
		}
		s.mu.Unlock()
		return vault.Item{}, nil, err
	}
	// The field to release must exist and be releasable here, or the
	// request is refused before the prompt (ruling c5): an item without its
	// Main field (a migrated v1 item whose secret was empty), or a locked
	// one (it needs the lock password, which this path cannot carry).
	main, _ := mainField(it.Type)
	if f, ok := it.Field(main); !ok || f.Level == vault.LevelLocked {
		err := vault.ErrNoField
		if ok {
			err = vault.ErrFieldLocked
		}
		s.refusedUnprompted(r, "no-field", kind, it.Name, err)
		s.mu.Unlock()
		return vault.Item{}, nil, err
	}
	u := spec.use
	if u.Action == "" {
		u.Action = actionFor(kind, it)
	}
	u.Snap = s.gate.Snapshot(it.ID)
	s.mu.Unlock()

	if r.Exe == "" {
		// Unidentified peer: never consult or record a grace grant (they are
		// keyed by exe); confirm every use.
		u.Graceable = false
		r.Exe = displayExe(r)
	}
	method, aerr := s.gate.Authorize(s.presenceCtx(ctx), it, r, u) // may prompt: s.mu not held
	if s.afterAuthorize != nil {
		s.afterAuthorize()
	}
	if spec.note != "" {
		method += "; " + spec.note
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil || s.epoch != epoch || errors.Is(aerr, policy.ErrLocked) {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, "locked", kind, keyFP
		s.auditBestEffort(e)
		return vault.Item{}, nil, ErrLocked
	}
	s.touchLocked()
	if aerr == nil {
		if cur, err := v.Get(it.ID); err != nil || cur.ID != it.ID || cur.Version != it.Version {
			aerr = policy.ErrRevoked // changed since it was read (B-07)
		}
	}
	if errors.Is(aerr, policy.ErrRevoked) {
		// The item was edited or deleted while the prompt was open: a
		// conflict (retry), not a presence failure (M-new-1).
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, "revoked", kind, keyFP
		s.auditBestEffort(e)
		return vault.Item{}, nil, ErrConflict
	}
	if aerr != nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, "denied", kind, keyFP
		var ret error = ErrDenied
		var le *hw.LockoutError
		if errors.As(aerr, &le) {
			e.Decision, ret = "lockout", aerr
		} else if errors.Is(aerr, hw.ErrUnavailable) {
			e.Decision, ret = "unavailable", ErrPresenceUnavailable
			if ctx.Err() == nil {
				presenceUnavailable(aerr)
			}
		}
		s.auditBestEffort(e)
		return vault.Item{}, nil, ret
	}
	secret, err := v.RevealField(it.ID, main)
	if err != nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Key = it.Name, it.ID, "error", keyFP
		e.Method = kind + ": " + hw.CleanText(err.Error())
		s.auditBestEffort(e)
		return vault.Item{}, nil, err
	}
	if check != nil {
		dec, cerr := check(secret)
		secmem.Wipe(secret)
		secret = nil
		if cerr != nil {
			e := event(audit.KindDenied, &r)
			e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, dec, kind, keyFP
			s.auditBestEffort(e)
			return vault.Item{}, nil, cerr
		}
	}
	e := event(kind, &r)
	e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, "allow", method, keyFP
	if err := s.appendKeyed(e); err != nil {
		secmem.Wipe(secret)
		return vault.Item{}, nil, err
	}
	return it, secret, nil
}
