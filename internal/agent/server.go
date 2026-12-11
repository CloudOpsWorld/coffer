package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// DefaultIdleTimeout is the idle re-lock delay when Server.IdleTimeout is 0.
const DefaultIdleTimeout = 8 * time.Hour

// Service is an additional endpoint run alongside the control socket for
// the lifetime of Serve (Task 11's SSH agent plugs in here). It uses
// Server.Use for every secret it needs, so policy, audit and locking apply.
type Service interface {
	Serve(ctx context.Context, s *Server) error
}

// Server is the agent daemon. Exported fields are configuration, set before
// Serve; zero values take defaults from package store.
type Server struct {
	Vault       string        // vault file; default store.VaultPath()
	Log         string        // audit log; default "audit.log" next to Vault
	Socket      string        // ipc endpoint name; default store.SocketPath()
	Listener    net.Listener  // optional pre-made listener (tests); else ipc.Listen(Socket)
	Backend     hw.Backend    // device backend for unlock
	Presence    hw.Presence   // presence prompts (policy gate, key-management ops)
	Counter     hw.Counter    // rollback counter
	IdleTimeout time.Duration // idle re-lock; default DefaultIdleTimeout
	Services    []Service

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
	conns  map[net.Conn]struct{}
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
	s.gate = policy.New(s.Presence, time.Now)
	s.conns = map[net.Conn]struct{}{}
	s.idle = time.AfterFunc(time.Hour, s.idleCheck)
	s.idle.Stop()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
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
	go func() {
		<-ctx.Done()
		l.Close()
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
	}
	if s.IdleTimeout <= 0 {
		s.IdleTimeout = DefaultIdleTimeout
	}
	if s.Backend == nil || s.Presence == nil || s.Counter == nil {
		return errors.New("agent: Backend, Presence and Counter are required")
	}
	return nil
}

// serveConn identifies the peer once from the OS (never from the request)
// and then answers requests line by line.
func (s *Server) serveConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	s.connMu.Lock()
	if ctx.Err() != nil {
		s.connMu.Unlock()
		return
	}
	s.conns[c] = struct{}{}
	s.connMu.Unlock()
	defer func() {
		s.connMu.Lock()
		delete(s.conns, c)
		s.connMu.Unlock()
	}()

	pid, exe, err := ipc.Peer(c)
	if err != nil {
		writeJSON(c, Response{Err: "agent: cannot identify client process"})
		return
	}
	// exe stays "" when the OS cannot tell us: Use then refuses grace.
	r := policy.Requester{PID: pid, Exe: exe, Chain: ipc.ParentChain(pid, 4)}
	br := bufio.NewReaderSize(c, maxLine)
	for {
		line, err := readLine(br)
		if err != nil {
			if errors.Is(err, ErrBadRequest) {
				writeJSON(c, Response{Err: ErrBadRequest.Error()})
			}
			return
		}
		var q Request
		err = json.Unmarshal(line, &q)
		secmem.Wipe(line)
		var resp Response
		if err != nil {
			resp = Response{Err: ErrBadRequest.Error()}
		} else {
			resp = s.handle(ctx, r, &q)
		}
		secmem.Wipe(q.Secret)
		err = writeJSON(c, resp)
		secmem.Wipe(resp.Secret)
		if err != nil {
			return
		}
	}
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
			return
		}
	}
	_ = s.log.AppendLocked(e)
}

// lockLocked writes a keyed lock event (best effort), then wipes the vault
// keys and resets the policy gate.
func (s *Server) lockLocked(reason string, r *policy.Requester) {
	if s.v == nil {
		return
	}
	e := event(audit.KindLock, r)
	e.Method = reason
	_ = s.appendKeyed(e)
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

// attach installs a freshly opened vault: (re)opens the audit log, quarantines
// and rebases it if it fails verification, seals locked-time events, and
// arms the idle timer. On error the caller closes v.
func (s *Server) attach(v *vault.Vault) (quarantined string, err error) {
	snap, err := v.Snapshot() // authenticated vault id
	if err != nil {
		return "", err
	}
	if s.log != nil {
		s.log.Close() // reopen: Open re-reads and checks the whole file
		s.log = nil
	}
	keys := v.LogKeys()
	defer func() {
		for _, k := range keys {
			secmem.Wipe(k)
		}
	}()
	hs, hm := v.LogHead()
	l, err := audit.Open(s.Log, snap.VaultID)
	if errors.Is(err, audit.ErrTampered) {
		l, quarantined, hs, hm, err = s.quarantine(v, keys, hs, hm, snap.VaultID)
	}
	if err != nil {
		return "", err
	}
	seq, mac, err := l.Seal(keys, hs, hm)
	if errors.Is(err, audit.ErrTampered) && quarantined == "" {
		// Well-formed but failing MAC/head verification: same treatment.
		l.Close()
		l, quarantined, hs, hm, err = s.quarantine(v, keys, hs, hm, snap.VaultID)
		if err == nil {
			seq, mac, err = l.Seal(keys, hs, hm)
		}
	}
	if err != nil {
		l.Close()
		return "", err
	}
	if seq != hs || !bytes.Equal(mac, hm) {
		if err := v.SetLogHead(seq, mac); err != nil {
			l.Close()
			return "", err
		}
		if err := v.Save(); err != nil {
			l.Close()
			return "", err
		}
	}
	s.log, s.v, s.vaultID = l, v, snap.VaultID
	s.epoch++
	s.touchLocked()
	s.idle.Reset(s.IdleTimeout)
	return quarantined, nil
}

// quarantine moves the failing log aside, starts a fresh one and rebases it
// on the vault's head (the log-quarantined / log-rebased entries record what
// happened), and saves the new head.
func (s *Server) quarantine(v *vault.Vault, keys [][]byte, hs uint64, hm []byte, vaultID []byte) (*audit.Log, string, uint64, []byte, error) {
	np, err := audit.Quarantine(s.Log)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("agent: quarantine audit log: %w", err)
	}
	l, err := audit.Open(s.Log, vaultID)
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
	s.mu.Lock()
	if s.v == nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.Decision, e.Method = nameOrID, "locked", kind
		s.appendLocked(e)
		s.mu.Unlock()
		return vault.Item{}, nil, ErrLocked
	}
	v, epoch := s.v, s.epoch
	s.touchLocked()
	it, err := v.Get(nameOrID)
	s.mu.Unlock()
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
		e.Item, e.ItemID, e.Decision, e.Method = it.Name, it.ID, "locked", kind
		if s.v == nil {
			s.appendLocked(e)
		} else {
			_ = s.appendKeyed(e)
		}
		return vault.Item{}, nil, ErrLocked
	}
	s.touchLocked()
	if aerr != nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method = it.Name, it.ID, "denied", kind
		if errors.Is(aerr, hw.ErrUnavailable) {
			e.Decision = "unavailable"
		}
		_ = s.appendKeyed(e)
		return vault.Item{}, nil, ErrDenied
	}
	secret, err := v.Reveal(it.ID)
	if err != nil {
		return vault.Item{}, nil, err
	}
	e := event(kind, &r)
	e.Item, e.ItemID, e.Decision, e.Method = it.Name, it.ID, "allow", method
	if err := s.appendKeyed(e); err != nil {
		secmem.Wipe(secret)
		return vault.Item{}, nil, err
	}
	return it, secret, nil
}
