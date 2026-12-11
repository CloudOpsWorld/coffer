package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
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
	Vault       string        // vault file; default store.VaultPath()
	Log         string        // audit log; default "audit.log" next to Vault
	Socket      string        // ipc endpoint name; default store.SocketPath()
	Listener    net.Listener  // optional pre-made listener (tests); else ipc.Listen(Socket)
	Backend     hw.Backend    // device backend for unlock
	Presence    hw.Presence   // presence prompts (policy gate, key-management ops)
	Counter     hw.Counter    // rollback counter
	IdleTimeout time.Duration // idle re-lock; default DefaultIdleTimeout
	ConnTimeout time.Duration // max wait for a request line / response write; default DefaultConnTimeout
	MaxConns    int           // concurrent control connections (SSH ones not counted); default DefaultMaxConns
	Services    []Service

	// SSH agent endpoint: SSHListener if set, else ipc.Listen(SSHSocket).
	SSHSocket         string
	SSHListener       net.Listener
	NoSSH             bool          // no SSH agent, even with the production defaults
	SSHMaxConns       int           // concurrent SSH agent connections; default DefaultSSHMaxConns
	SSHRequestTimeout time.Duration // max time per SSH request incl. its prompt; default DefaultSSHRequestTimeout

	gate *policy.Gate
	idle *time.Timer

	// unlockMu serialises unlock attempts (held across vault.Open).
	unlockMu sync.Mutex
	// mu serialises all vault and audit-log mutations. It is not held across
	// presence prompts or unlock's vault.Open; it IS held across passwd's
	// ChangePassphrase (backend secret + KDF).
	mu      sync.Mutex
	v       *vault.Vault // nil while locked
	vaultID []byte       // authenticated id of the unlocked vault
	log     *audit.Log   // nil until first needed
	epoch   uint64       // bumped on every unlock and lock
	lastUse time.Time

	connMu sync.Mutex
	conns  map[net.Conn]bool // value: SSH agent connection
	sshN   int               // SSH agent connections in conns

	refusals map[refusalKey]*refusal // rate limiter for unkeyed SSH refusal events (s.mu)

	stop context.CancelFunc // ends Serve (shutdown op); set before the first Accept
}

// Serve runs the agent until ctx is done, then locks the vault (keyed lock
// event) and returns nil. The vault key material lives in a secmem.Lock'ed
// buffer inside vault.Vault; core dumps are disabled first.
func (s *Server) Serve(ctx context.Context) error {
	secmem.DisableCoreDumps()
	if err := s.defaults(); err != nil {
		return err
	}
	l := s.Listener
	if l == nil {
		var err error
		if l, err = ipc.Listen(s.Socket); err != nil {
			return err
		}
	}
	sshL, err := s.listenSSH()
	if err != nil {
		l.Close()
		return err
	}
	s.gate = policy.New(s.Presence, time.Now)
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

// ---- state helpers (callers hold s.mu) ----

func (s *Server) touchLocked() { s.lastUse = time.Now() }

func (s *Server) idleCheck() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil {
		return
	}
	if left := s.IdleTimeout - time.Since(s.lastUse); left > 0 {
		s.idle.Reset(left)
		return
	}
	s.lockLocked("idle", nil)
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
	snap, err := v.Snapshot()
	if err != nil {
		l.Close()
		return "", err
	}
	s.log, s.v, s.vaultID = l, v, snap.VaultID
	s.epoch++
	s.touchLocked()
	s.idle.Reset(s.IdleTimeout)
	return quarantined, nil
}

// OpenLog opens the audit log at path for the unlocked vault v: it
// quarantines and rebases the log if it fails verification, seals
// locked-time events, and anchors (SetLogHead + Save) the resulting head in
// v. It returns the open log and the quarantined file's path, if any. Used by
// the agent on unlock and by the CLI after an in-process restore.
func OpenLog(v *vault.Vault, path string) (l *audit.Log, quarantined string, err error) {
	snap, err := v.Snapshot() // authenticated vault id
	if err != nil {
		return nil, "", err
	}
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	hs, hm := v.LogHead()
	l, err = audit.Open(path, snap.VaultID)
	if errors.Is(err, audit.ErrTampered) {
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, snap.VaultID)
	}
	if err != nil {
		return nil, "", err
	}
	seq, mac, err := l.Seal(keys, hs, hm)
	if errors.Is(err, audit.ErrTampered) && quarantined == "" {
		// Well-formed but failing MAC/head verification: same treatment.
		l.Close()
		l, quarantined, hs, hm, err = quarantineLog(path, v, keys, hs, hm, snap.VaultID)
		if err == nil {
			seq, mac, err = l.Seal(keys, hs, hm)
		}
	}
	if err != nil {
		if l != nil {
			l.Close()
		}
		return nil, "", err
	}
	if seq != hs || !bytes.Equal(mac, hm) {
		if err := v.SetLogHead(seq, mac); err != nil {
			l.Close()
			return nil, "", err
		}
		if err := v.Save(); err != nil {
			l.Close()
			return nil, "", err
		}
	}
	return l, quarantined, nil
}

// quarantineLog moves the failing log aside, starts a fresh one and rebases
// it on the vault's head (the log-quarantined / log-rebased entries record
// what happened), and saves the new head.
func quarantineLog(path string, v *vault.Vault, keys [][]byte, hs uint64, hm []byte, vaultID []byte) (*audit.Log, string, uint64, []byte, error) {
	np, err := audit.Quarantine(path)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("agent: quarantine audit log: %w", err)
	}
	l, err := audit.Open(path, vaultID)
	if err != nil {
		return nil, "", 0, nil, err
	}
	seq, mac, err := l.Rebase(keys, hs, hm)
	if err == nil {
		err = v.SetLogHead(seq, mac)
	}
	if err == nil {
		err = v.Save()
	}
	if err != nil {
		l.Close()
		return nil, "", 0, nil, err
	}
	return l, np, seq, mac, nil
}

// Use authorises (policy gate, presence) and reveals one item's secret for
// requester r, writing an audit event of the given kind (audit.KindReveal,
// audit.KindSSHSign). The caller must wipe the secret. Returns ErrLocked,
// ErrDenied or vault.ErrNotFound on refusal; nothing is revealed if the
// audit record cannot be written.
func (s *Server) Use(ctx context.Context, nameOrID string, r policy.Requester, kind string) (vault.Item, []byte, error) {
	return s.use(ctx, nameOrID, r, kind, "", nil)
}

// SecretCheck consumes a revealed secret before the use is recorded (e.g.
// parse an SSH key, check it, sign). It must not retain secret. On failure
// it returns the audit decision to record (e.g. "key-mismatch") and an error.
type SecretCheck func(secret []byte) (decision string, err error)

// use is Use with keyFP recorded in the audit events (ssh-sign). For
// audit.KindSSHSign only ssh-key items are eligible. With check, the secret
// is handed to check (with s.mu held) and wiped, never returned; the allow
// event is written only if check succeeds, a denied event with check's
// decision otherwise.
func (s *Server) use(ctx context.Context, nameOrID string, r policy.Requester, kind, keyFP string, check SecretCheck) (vault.Item, []byte, error) {
	s.mu.Lock()
	if s.v == nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.Decision, e.Method, e.Key = nameOrID, "locked", kind, keyFP
		s.appendLocked(e)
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
	s.mu.Unlock()
	if err == nil && kind == audit.KindSSHSign && it.Type != vault.TypeSSHKey {
		err = vault.ErrNotFound
	}
	if err != nil {
		return vault.Item{}, nil, err
	}

	if r.Exe == "" {
		// Unidentified peer: never consult or record a grace grant (they are
		// keyed by exe); confirm every use.
		it.Policy = vault.Policy{Mode: vault.PolicyConfirm}
		r.Exe = displayExe(r)
	}
	method, aerr := s.gate.Authorize(ctx, it, r) // may prompt: s.mu not held

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.v == nil || s.epoch != epoch || errors.Is(aerr, policy.ErrLocked) {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, "locked", kind, keyFP
		s.auditBestEffort(e)
		return vault.Item{}, nil, ErrLocked
	}
	s.touchLocked()
	if aerr != nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, "denied", kind, keyFP
		if errors.Is(aerr, hw.ErrUnavailable) {
			e.Decision = "unavailable"
		}
		s.auditBestEffort(e)
		return vault.Item{}, nil, ErrDenied
	}
	secret, err := v.Reveal(it.ID)
	if err != nil {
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
