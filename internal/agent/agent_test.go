package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/crypto/recovery"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
	"coffer/internal/ipc/ipctest"
	"coffer/internal/policy"
	"coffer/internal/vault"
)

var pass = []byte("correct horse battery staple")

type env struct {
	dir, vaultPath, logPath, sock string
	be                            *soft.FakeHardware
	ctr                           hw.Counter
	srv                           *Server
}

// endpoint returns a fresh agent endpoint: a pipe name on Windows, else a
// socket in a short directory (t.TempDir can exceed sun_path on macOS).
func endpoint(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		b := make([]byte, 6)
		rand.Read(b)
		return "coffer-agent-test-" + hex.EncodeToString(b)
	}
	return filepath.Join(ipctest.Dir(t), "s", "agent.sock")
}

// newEnv creates a vault with one password item ("github" = "hunter2") and
// starts a Server on a real ipc listener.
func newEnv(t *testing.T, p hw.Presence, idle time.Duration, opts ...func(*Server)) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{dir: dir, vaultPath: filepath.Join(dir, "vault.coffer"), logPath: filepath.Join(dir, "audit.log"),
		be: soft.NewFakeHardware(), ctr: soft.NewCounter(dir)}
	v, rk, err := vault.Create(e.vaultPath, pass, e.be, e.ctr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	rk.Wipe()
	if err := v.Put(vault.Item{Name: "github", Type: vault.TypeLogin, Fields: []vault.Field{{Name: "username", Kind: vault.KindText, Level: vault.LevelPlain}, {Name: "password", Kind: vault.KindPassword, Level: vault.LevelSecret}}}, map[string][]byte{"username": []byte("alice"), "password": []byte("hunter2")}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	e.sock = endpoint(t)
	l, err := ipc.Listen(e.sock)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	e.srv = &Server{Vault: e.vaultPath, Log: e.logPath, Socket: e.sock, Listener: l,
		Backend: e.be, Presence: p, Counter: e.ctr, IdleTimeout: idle}
	for _, o := range opts {
		o(e.srv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		waitStopped(t, e.srv)
	})
	return e
}

// waitStopped waits for the work a stopped Serve leaves running (final
// audit writes past their bounded wait, slow on a loaded CI runner) so
// the audit log is closed before the test's directory is removed: on
// Windows an open file cannot be deleted.
func waitStopped(t *testing.T, srv *Server) {
	t.Helper()
	if !srv.WaitStopped(30 * time.Second) {
		t.Errorf("the stopped agent's final audit writes did not end: the audit log is still open")
	}
}

func (e *env) client(t *testing.T) *Client {
	t.Helper()
	c, err := Dial(e.sock)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (e *env) events(t *testing.T) []audit.Event {
	t.Helper()
	f, err := os.Open(e.logPath)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	defer f.Close()
	var out []audit.Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("log line %q: %v", sc.Text(), err)
		}
		out = append(out, ev)
	}
	return out
}

func lastOfKind(evs []audit.Event, kind string) (audit.Event, bool) {
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Kind == kind {
			return evs[i], true
		}
	}
	return audit.Event{}, false
}

func TestUnlockGetLock(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if st, err := c.Status(); err != nil || st.Unlocked {
		t.Fatalf("Status before unlock: %+v %v", st, err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	// A client-supplied pid must be ignored: identity comes from the OS.
	resp, err := c.Call(Request{Op: "reveal-field", Args: map[string]string{"name": "github", "pid": "1", "exe": "/bin/evil"}})
	if err != nil || !resp.OK || string(resp.Secret) != "hunter2" {
		t.Fatalf("get: %+v %v", resp, err)
	}
	if err := c.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if st, _ := c.Status(); st.Unlocked {
		t.Fatal("still unlocked after Lock")
	}
	if _, err := c.Get("github"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Get after lock: %v, want ErrLocked", err)
	}
	evs := e.events(t)
	rv, ok := lastOfKind(evs, audit.KindReveal)
	if !ok || rv.PID != os.Getpid() || rv.Item != "github" || !rv.Keyed || rv.Method != "presence" {
		t.Fatalf("reveal event: %+v (found %v)", rv, ok)
	}
	if rv.Requester == "" || strings.Contains(rv.Requester, "evil") {
		t.Fatalf("reveal requester %q", rv.Requester)
	}
	for _, k := range []string{audit.KindUnlock, audit.KindLock} {
		if ev, ok := lastOfKind(evs, k); !ok || !ev.Keyed {
			t.Fatalf("missing keyed %s event: %+v", k, evs)
		}
	}
	for _, ev := range evs {
		if strings.Contains(ev.Item+ev.ItemID+ev.Method+ev.Decision+ev.Requester, "hunter2") {
			t.Fatalf("secret leaked into audit log: %+v", ev)
		}
	}
}

func TestGetWhileLocked(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	resp, err := c.Call(Request{Op: "reveal-field", Args: map[string]string{"name": "github"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Err != "locked" || resp.Secret != nil {
		t.Fatalf("get while locked: %+v, want Err \"locked\"", resp)
	}
	if _, err := c.Get("github"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Get: %v", err)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Keyed || ev.Decision != "locked" || ev.PID != os.Getpid() {
		t.Fatalf("locked denial not recorded unkeyed: %+v (%v)", ev, ok)
	}
}

func TestGetDeniedWritesAuditEvent(t *testing.T) {
	e := newEnv(t, soft.NewDenyingPresence(), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	s, err := c.Get("github")
	if !errors.Is(err, ErrDenied) || s != nil {
		t.Fatalf("Get with denying presence: %q %v", s, err)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || !ev.Keyed || ev.Item != "github" || ev.PID != os.Getpid() || ev.Decision != "denied" {
		t.Fatalf("denied event: %+v (%v)", ev, ok)
	}
}

func TestIdleRelock(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 50*time.Millisecond)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		st, err := c.Status() // status must not count as activity
		if err != nil {
			t.Fatal(err)
		}
		if !st.Unlocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("vault not re-locked after idle timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// "idle", or "idle; recorded unkeyed: ..." when the idle check found
	// the agent busy (here: a Status poll holding s.mu) and wiped at once
	// (§41, residual r4).
	if ev, ok := lastOfKind(e.events(t), audit.KindLock); !ok || ev.Method != "idle" && !strings.HasPrefix(ev.Method, "idle; recorded unkeyed") {
		t.Fatalf("idle lock event: %+v (%v)", ev, ok)
	}
	if _, err := c.Get("github"); !errors.Is(err, ErrLocked) {
		t.Fatalf("Get after idle: %v", err)
	}
}

func TestConcurrentClients(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	if _, err := e.client(t).Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 30)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := Dial(e.sock)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			for j := 0; j < 3; j++ {
				s, err := c.Get("github")
				if err != nil {
					errs <- err
					return
				}
				if string(s) != "hunter2" {
					errs <- errors.New("wrong secret")
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("client: %v", err)
	}
	rep, err := e.client(t).AuditVerify()
	if err != nil {
		t.Fatalf("audit verify after concurrent gets: %v", err)
	}
	if n := countKind(e.events(t), audit.KindReveal); n != 30 {
		t.Fatalf("%d reveal events, want 30 (report %+v)", n, rep)
	}
}

func countKind(evs []audit.Event, k string) int {
	n := 0
	for _, ev := range evs {
		if ev.Kind == k {
			n++
		}
	}
	return n
}

func TestWrongPassphraseAudited(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock([]byte("wrong")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("Unlock wrong: %v", err)
	}
	if ev, ok := lastOfKind(e.events(t), audit.KindUnlockFailed); !ok || ev.Keyed || ev.PID != os.Getpid() {
		t.Fatalf("unlock-failed event: %+v (%v)", ev, ok)
	}
	// The next unlock seals the unkeyed events into the keyed chain.
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatalf("AuditVerify: %v", err)
	}
	if _, ok := lastOfKind(e.events(t), audit.KindSeal); !ok {
		t.Fatal("no seal entry after unlock following locked events")
	}
}

func TestPutListShowDelete(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := putMain(c, PutArgs{Name: "aws", Type: "token", Tags: []string{"cloud", "prod"}},
		[]byte("AKIA-secret"), map[string]string{"account": "123"})
	if err != nil || m.ID == "" || m.Name != "aws" {
		t.Fatalf("Put: %+v %v", m, err)
	}
	if _, err := putMain(c, PutArgs{Name: "aws", Type: "token"}, []byte("x")); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate Put: %v", err)
	}
	items, err := c.List(ListFilter{})
	if err != nil || len(items) != 2 {
		t.Fatalf("List: %+v %v", items, err)
	}
	sh, err := c.Show("aws")
	if err != nil || sh.Plain("account") != "123" || len(sh.Tags) != 2 || sh.Type != "api-token" {
		t.Fatalf("Show: %+v %v", sh, err)
	}
	// Update keeps the secret when none is sent, and merges fields.
	if _, err := putMain(c, PutArgs{ID: m.ID}, nil, map[string]string{"region": "eu"}); err != nil {
		t.Fatalf("update: %v", err)
	}
	if s, err := c.Get("aws"); err != nil || string(s) != "AKIA-secret" {
		t.Fatalf("Get after update: %q %v", s, err)
	}
	if sh, _ := c.Show(m.ID); sh.Plain("region") != "eu" || sh.Plain("account") != "123" || sh.Version != 2 {
		t.Fatalf("Show after update: %+v", sh)
	}
	if err := c.Delete("aws"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Show("aws"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Show deleted: %v", err)
	}
	// Changes are persisted: lock, unlock and look again.
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if items, _ := c.List(ListFilter{}); len(items) != 1 {
		t.Fatalf("after relock: %+v", items)
	}
	evs := e.events(t)
	if countKind(evs, audit.KindPut) != 2 || countKind(evs, audit.KindDelete) != 1 {
		t.Fatalf("put/delete events missing: %+v", evs)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatal(err)
	}
}

func TestKeyManagementOps(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	// rekey: data and audit chain survive, log key rotated.
	if err := c.Rekey(); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if s, err := c.Get("github"); err != nil || string(s) != "hunter2" {
		t.Fatalf("Get after rekey: %q %v", s, err)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatalf("AuditVerify after rekey: %v", err)
	}
	if _, ok := lastOfKind(e.events(t), audit.KindLogKeyRotated); !ok {
		t.Fatal("no log-key-rotated entry")
	}
	// rotate-recovery returns a key that opens the vault.
	rs, err := c.RotateRecovery(pass)
	if err != nil {
		t.Fatalf("RotateRecovery: %v", err)
	}
	rk, err := recovery.Parse(string(rs))
	if err != nil {
		t.Fatalf("returned recovery key does not parse: %v", err)
	}
	// passwd
	newPass := []byte("another long passphrase")
	if err := c.Passwd(pass, newPass); err != nil {
		t.Fatalf("Passwd: %v", err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	v, err := vault.OpenWithRecovery(e.vaultPath, rk, e.ctr)
	if err != nil {
		t.Fatalf("open with rotated recovery key: %v", err)
	}
	v.Close()
	rk.Wipe()
	if _, err := c.Unlock(pass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("old passphrase after passwd: %v", err)
	}
	if _, err := c.Unlock(newPass); err != nil {
		t.Fatalf("new passphrase: %v", err)
	}
	if _, err := c.AuditVerify(); err != nil {
		t.Fatalf("AuditVerify at end: %v", err)
	}
	evs := e.events(t)
	for _, k := range []string{audit.KindRekey, audit.KindRotateRecovery, audit.KindPasswd} {
		if _, ok := lastOfKind(evs, k); !ok {
			t.Fatalf("missing %s event", k)
		}
	}
	// rotate-recovery rekeys too (A-01): a second log-key hand-off.
	n := 0
	for _, ev := range evs {
		if ev.Kind == audit.KindLogKeyRotated {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d log-key-rotated entries, want 2 (rekey, rotate-recovery)", n)
	}
}

func TestBackupAndBadEnrollCode(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if err := c.Backup(filepath.Join(e.dir, "b.cofferbak")); !errors.Is(err, ErrLocked) {
		t.Fatalf("Backup while locked: %v", err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	// Never into the data directory (it could overwrite counter2.json,
	// counter.json, audit.log, pending files).
	for _, o := range []string{filepath.Join(e.dir, "counter2.json"), filepath.Join(e.dir, "counter.json"), e.logPath, filepath.Join(e.dir, "b.cofferbak")} {
		if err := c.Backup(o); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("Backup to %s: %v, want ErrBadRequest", o, err)
		}
	}
	out := filepath.Join(t.TempDir(), "b.cofferbak")
	if err := c.Backup(out); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Fatalf("backup file: %v", err)
	}
	if _, ok := lastOfKind(e.events(t), audit.KindBackup); !ok {
		t.Fatal("no backup event")
	}
	if _, err := c.EnrollApprove("123456", filepath.Join(t.TempDir(), "x.coffer")); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("EnrollApprove with a bad code: %v", err)
	}
	if resp, _ := c.Call(Request{Op: "frobnicate"}); resp.OK {
		t.Fatal("unknown op accepted")
	}
}

func TestTamperedLogQuarantinedOnUnlock(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("github"); err != nil {
		t.Fatal(err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.Replace(b, []byte(`"item":"github"`), []byte(`"item":"gitlab"`), 1)
	if err := os.WriteFile(e.logPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := c.Unlock(pass)
	if err != nil {
		t.Fatalf("Unlock with tampered log: %v", err)
	}
	if info.LogQuarantined == "" {
		t.Fatalf("unlock did not report quarantine: %+v", info)
	}
	if _, err := os.Stat(info.LogQuarantined); err != nil {
		t.Fatalf("quarantined file: %v", err)
	}
	rep, err := c.AuditVerify()
	if err != nil || !rep.Rebased {
		t.Fatalf("AuditVerify after quarantine: %+v %v", rep, err)
	}
}

func TestEnsureRunningSpawnsOnce(t *testing.T) {
	name := endpoint(t)
	spawned := 0
	var e *env
	spawn := func() error {
		spawned++
		e = newEnvAt(t, name)
		return nil
	}
	c, err := ensureRunning(name, spawn, true, 5*time.Second)
	if err != nil {
		t.Fatalf("ensureRunning: %v", err)
	}
	c.Close()
	c, err = ensureRunning(name, spawn, true, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if spawned != 1 || e == nil {
		t.Fatalf("spawned %d times", spawned)
	}
	if _, err := c.Status(); err != nil {
		t.Fatal(err)
	}
}

// A presence backend that needs the agent's terminal must never get a
// detached agent: no spawn, and the error is ErrPresenceUnavailable. A
// running agent is still used.
func TestEnsureRunningNoSpawnForTerminalPresence(t *testing.T) {
	name := endpoint(t)
	spawn := func() error { t.Fatal("spawned an agent for a terminal-only presence"); return nil }
	if _, err := ensureRunning(name, spawn, false, time.Second); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("ensureRunning without spawning = %v, want ErrPresenceUnavailable", err)
	}
	newEnvAt(t, name)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c, err := Dial(name); err == nil {
			c.Close()
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("agent not reachable: %v", err)
		}
	}
	c, err := ensureRunning(name, spawn, false, time.Second)
	if err != nil {
		t.Fatalf("ensureRunning with an agent running: %v", err)
	}
	c.Close()
}

// A socket path over the system's limit (a long COFFER_HOME; macOS allows
// 103 bytes): the client says so and why, and starts no agent that could
// never listen there.
func TestEnsureRunningSocketPathTooLong(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("named pipes have no socket path limit")
	}
	name := filepath.Join(ipctest.Dir(t), strings.Repeat("d", 120), "agent.sock")
	spawn := func() error { t.Fatal("spawned an agent for a socket path that cannot work"); return nil }
	for _, allow := range []bool{true, false} {
		_, err := ensureRunning(name, spawn, allow, time.Second)
		if !errors.Is(err, ipc.ErrPathTooLong) || !strings.Contains(err.Error(), "COFFER_HOME") {
			t.Fatalf("ensureRunning (spawn %v) = %v, want ErrPathTooLong naming COFFER_HOME", allow, err)
		}
	}
}

type unavailablePresence struct{}

func (unavailablePresence) Confirm(context.Context, hw.Prompt) error {
	return fmt.Errorf("%w: no terminal to ask on: test", hw.ErrUnavailable)
}

// A presence that cannot ask (detached agent, no terminal) is reported as
// ErrPresenceUnavailable with audit decision "unavailable", never as denied,
// for secret use and for changes alike.
func TestPresenceUnavailableIsNotDenied(t *testing.T) {
	e := newEnv(t, unavailablePresence{}, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	s, err := c.Get("github")
	if !errors.Is(err, ErrPresenceUnavailable) || errors.Is(err, ErrDenied) || s != nil {
		t.Fatalf("Get without presence: %q %v", s, err)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Item != "github" || ev.Decision != "unavailable" {
		t.Fatalf("refusal event: %+v (%v)", ev, ok)
	}
	if err := c.Delete("github"); !errors.Is(err, ErrPresenceUnavailable) {
		t.Fatalf("Delete without presence: %v", err)
	}
	ev, ok = lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Method != "delete" || ev.Decision != "unavailable" {
		t.Fatalf("delete refusal event: %+v (%v)", ev, ok)
	}
}

// A change Put would refuse (grace policy on a non-ssh-key type) is refused
// before the presence prompt.
func TestPolicyTypeCheckedBeforePrompt(t *testing.T) {
	p := &countingPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key", Policy: "grace", GraceMinutes: 5}, testKey("k")); err != nil {
		t.Fatal(err)
	}
	m, _ := c.Show("deploy")
	n := p.count()
	if _, err := putMain(c, PutArgs{ID: m.ID, Type: "password"}, nil); err == nil || !strings.Contains(err.Error(), "grace") {
		t.Fatalf("type change of a grace item: %v", err)
	}
	if p.count() != n {
		t.Fatal("prompted for a change that is refused anyway")
	}
}

// Requests refused while locked are audited unkeyed at most once per
// (requester, item, op) per window, so a local process cannot grow the log
// without bound.
func TestLockedRefusalsRateLimited(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	for i := 0; i < 50; i++ {
		c.Get("github")
		c.List(ListFilter{})
	}
	evs := e.events(t)
	if n := countKind(evs, audit.KindDenied); n != 2 {
		t.Fatalf("%d locked refusal events for 100 refused requests, want 2", n)
	}
}

// Only detail-carrying codes match by prefix; a free-form error starting
// with a code word stays free-form.
func TestRemoteErrExactCodes(t *testing.T) {
	if err := remoteErr("exists: something else"); errors.Is(err, ErrExists) {
		t.Fatalf("remoteErr matched a free-form error to ErrExists: %v", err)
	}
	if err := remoteErr("exists"); err != ErrExists {
		t.Fatalf("remoteErr(exists) = %v", err)
	}
	if err := remoteErr(ErrAuditTampered.Error() + ": seq 3: MAC mismatch"); !errors.Is(err, ErrAuditTampered) ||
		!strings.Contains(err.Error(), "seq 3") {
		t.Fatalf("remoteErr(tampered: detail) = %v", err)
	}
	if err := remoteErr("presence unavailable"); err != ErrPresenceUnavailable {
		t.Fatalf("remoteErr(presence unavailable) = %v", err)
	}
}

// newEnvAt is newEnv(auto presence) listening on a given endpoint name.
func newEnvAt(t *testing.T, name string) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{dir: dir, vaultPath: filepath.Join(dir, "vault.coffer"), logPath: filepath.Join(dir, "audit.log"),
		be: soft.NewFakeHardware(), ctr: soft.NewCounter(dir), sock: name}
	e.srv = &Server{Vault: e.vaultPath, Log: e.logPath, Socket: name, Backend: e.be,
		Presence: soft.NewPresence(true), Counter: e.ctr}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done; waitStopped(t, e.srv) })
	return e
}

type countingPresence struct {
	mu sync.Mutex
	n  int
}

func (p *countingPresence) Confirm(ctx context.Context, _ hw.Prompt) error {
	p.mu.Lock()
	p.n++
	p.mu.Unlock()
	return nil
}

func (p *countingPresence) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.n
}

// An unidentified peer (exe "") must never get or record a grace grant.
func TestUnknownExeNeverGraced(t *testing.T) {
	p := &countingPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key", Policy: "grace", GraceMinutes: 10}, testKey("k")); err != nil {
		t.Fatal(err)
	}
	base := p.count() // the put itself was confirmed
	ctx := context.Background()
	m, err := c.Show("deploy")
	if err != nil {
		t.Fatal(err)
	}
	use := func(r policy.Requester) {
		t.Helper()
		err := e.srv.UseSSHKey(ctx, m.ID, "SHA256:k", r, localBind, func([]byte) (string, error) { return "", nil })
		if err != nil {
			t.Fatalf("UseSSHKey: %v", err)
		}
	}
	unknown := policy.Requester{PID: 4242}
	use(unknown)
	use(unknown)
	if n := p.count() - base; n != 2 {
		t.Fatalf("unknown exe: %d prompts, want 2 (no grace)", n)
	}
	known := policy.Requester{PID: 4243, Exe: "/usr/bin/ssh"}
	use(known)
	use(known)
	if n := p.count() - base; n != 3 {
		t.Fatalf("known exe: %d prompts total, want 3 (second use graced)", n)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindSSHSign)
	if !strings.HasPrefix(ev.Method, "grace;") {
		t.Fatalf("last ssh-sign method %q, want grace", ev.Method)
	}
}

func secmemWipe(b []byte) { clear(b) }

func TestConcurrentUnlocks(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		c := e.client(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Unlock(pass)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Unlock: %v", err)
		}
	}
	if ev, ok := lastOfKind(e.events(t), audit.KindUnlockFailed); ok {
		t.Fatalf("spurious unlock-failed: %+v", ev)
	}
	if _, err := e.client(t).AuditVerify(); err != nil {
		t.Fatal(err)
	}
}

func TestBackupRelativePathRefused(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	resp, err := c.Call(Request{Op: "backup", Args: map[string]string{"out": "rel.cofferbak"}})
	if err != nil || resp.OK || resp.Err != ErrBadRequest.Error() {
		t.Fatalf("relative backup path: %+v %v", resp, err)
	}
}

// switchPresence approves until deny is set.
type switchPresence struct {
	mu      sync.Mutex
	deny    bool
	prompts []hw.Prompt
}

func (p *switchPresence) Confirm(ctx context.Context, pr hw.Prompt) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prompts = append(p.prompts, pr)
	if p.deny {
		return hw.ErrDenied
	}
	return nil
}

func (p *switchPresence) set(deny bool) { p.mu.Lock(); p.deny = deny; p.mu.Unlock() }

func TestMutationsNeedPresence(t *testing.T) {
	p := &switchPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if _, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key"}, testKey("key-v1")); err != nil {
		t.Fatal(err)
	}
	before, _ := c.Show("deploy")
	p.set(true)
	// Policy downgrade and secret overwrite refused, item unchanged.
	if _, err := putMain(c, PutArgs{ID: before.ID, Policy: "grace", GraceMinutes: 60}, testKey("evil")); !errors.Is(err, ErrDenied) {
		t.Fatalf("put with denied presence: %v", err)
	}
	if err := c.Delete("deploy"); !errors.Is(err, ErrDenied) {
		t.Fatalf("delete with denied presence: %v", err)
	}
	if err := c.Backup(filepath.Join(t.TempDir(), "x.cofferbak")); !errors.Is(err, ErrDenied) {
		t.Fatalf("backup with denied presence: %v", err)
	}
	if err := c.Rekey(); !errors.Is(err, ErrDenied) {
		t.Fatalf("rekey with denied presence: %v", err)
	}
	if err := c.Passwd(pass, []byte("new passphrase here")); !errors.Is(err, ErrDenied) {
		t.Fatalf("passwd with denied presence: %v", err)
	}
	if k, err := c.RotateRecovery(pass); !errors.Is(err, ErrDenied) || k != nil {
		t.Fatalf("rotate-recovery with denied presence: %q %v", k, err)
	}
	after, err := c.Show("deploy")
	if err != nil || after.Version != before.Version || after.Policy != before.Policy {
		t.Fatalf("item changed despite denial: %+v -> %+v (%v)", before, after, err)
	}
	p.set(false)
	if s, err := c.Get("deploy"); err != nil || string(s) != string(testKey("key-v1")) {
		t.Fatalf("secret after denied put: %q %v", s, err)
	}
	evs := e.events(t)
	n := 0
	for _, ev := range evs {
		if ev.Kind == audit.KindDenied && ev.Keyed && ev.Decision == "denied" {
			n++
		}
	}
	if n != 6 {
		t.Fatalf("%d keyed denied events, want 6", n)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pr := range p.prompts {
		if pr.Item == "" || pr.Reason == "" || pr.Requester == "" {
			t.Fatalf("prompt without op/item/requester: %+v", pr)
		}
	}
}

func TestPutPolicyValidation(t *testing.T) {
	p := &switchPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	for _, a := range []PutArgs{
		{Name: "k1", Type: "ssh-key", Policy: "grace", GraceMinutes: 0},
		{Name: "k2", Type: "ssh-key", Policy: "grace", GraceMinutes: 1441},
		{Name: "k3", Type: "ssh-key", Policy: "grace", GraceMinutes: -5},
		{Name: "k4", Type: "ssh-key", Policy: "always"},
	} {
		if _, err := putMain(c, a, []byte("x")); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("Put %+v: %v, want ErrBadRequest", a, err)
		}
	}
	p.mu.Lock()
	n := len(p.prompts)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d prompts for invalid requests, want 0", n)
	}
	if _, err := putMain(c, PutArgs{Name: "ok", Type: "ssh-key", Policy: "grace", GraceMinutes: 1440}, testKey("x")); err != nil {
		t.Fatalf("valid grace put: %v", err)
	}
}

func TestDeniedKeyOpsChangeNothing(t *testing.T) {
	p := &switchPresence{deny: true}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	c.Passwd(pass, []byte("other passphrase"))
	c.RotateRecovery(pass)
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("old passphrase no longer works after denied passwd: %v", err)
	}
}

// presenceHook runs hook (once) inside the first Confirm, then approves.
type presenceHook struct {
	switchPresence
	once sync.Once
	hook func()
}

func (p *presenceHook) Confirm(ctx context.Context, pr hw.Prompt) error {
	p.once.Do(p.hook)
	return p.switchPresence.Confirm(ctx, pr)
}

func TestUpdatePromptNamesStoredItem(t *testing.T) {
	p := &switchPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key"}, testKey("k"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := putMain(c, PutArgs{ID: m.ID, Name: "github\x1b[2Jx\u202e", Policy: "grace", GraceMinutes: 1440}, testKey("new")); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	pr := p.prompts[len(p.prompts)-1]
	p.mu.Unlock()
	// The stored name first; the requester-chosen new name after it (B-04).
	if !strings.HasPrefix(pr.Item, "deploy, rename to github?[2Jx?") {
		t.Fatalf("prompt item %q, want the stored name \"deploy\" first", pr.Item)
	}
	for _, want := range []string{"policy→grace 1440m", "REPLACE SECRET", "rename"} {
		if !strings.Contains(pr.Reason, want) {
			t.Fatalf("prompt reason %q lacks %q", pr.Reason, want)
		}
	}
	if strings.ContainsAny(pr.Reason+pr.Item, "\x1b\u202e") {
		t.Fatalf("prompt not sanitised: %+v", pr)
	}
	// Delete prompts with the stored name too, even when addressed by id.
	if err := c.Delete(m.ID); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	pr = p.prompts[len(p.prompts)-1]
	p.mu.Unlock()
	if !strings.HasPrefix(pr.Item, "github?") || !strings.Contains(pr.Reason, "delete") {
		t.Fatalf("delete prompt %+v", pr)
	}
}

func TestConcurrentModificationDuringPromptAborts(t *testing.T) {
	p := &presenceHook{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	p.once.Do(func() {}) // not during unlock/put setup
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := putMain(c, PutArgs{Name: "deploy", Type: "ssh-key"}, testKey("k1"))
	if err != nil {
		t.Fatal(err)
	}
	p.once = sync.Once{}
	p.hook = func() { // another change lands while the user looks at the prompt
		e.srv.mu.Lock()
		defer e.srv.mu.Unlock()
		it, _ := e.srv.v.Get(m.ID)
		it.Fields = append(it.Fields, vault.Field{Name: "comment", Kind: vault.KindText, Level: vault.LevelPlain})
		if err := e.srv.v.Put(it, map[string][]byte{"comment": []byte("changed meanwhile")}); err != nil {
			t.Error(err)
		}
	}
	_, err = putMain(c, PutArgs{ID: m.ID, Policy: "grace", GraceMinutes: 60}, nil)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("update during concurrent change: %v, want ErrConflict", err)
	}
	sh, _ := c.Show(m.ID)
	if sh.Policy != "confirm" || sh.Plain("comment") != "changed meanwhile" {
		t.Fatalf("item after aborted update: %+v", sh)
	}
	if ev, ok := lastOfKind(e.events(t), audit.KindDenied); !ok || ev.Decision != "conflict" {
		t.Fatalf("conflict not audited: %+v", ev)
	}
}

func TestOversizedLineRejected(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	conn, err := ipc.Dial(e.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go func() {
		big := bytes.Repeat([]byte("a"), maxLine+10_000)
		conn.Write(big)
	}()
	lr := newLineReader(conn)
	line, err := lr.readLine()
	if err != nil {
		t.Fatalf("no response to oversized line: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil || resp.Err != ErrBadRequest.Error() {
		t.Fatalf("response %q (%v)", line, err)
	}
	if _, err := lr.readLine(); err == nil {
		t.Fatal("connection still open after oversized line")
	}
}

func TestIdleConnectionClosed(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) { s.ConnTimeout = 100 * time.Millisecond })
	conn, err := ipc.Dial(e.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read data from an idle connection")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("idle connection not closed")
	}
}

func TestMaxConns(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) { s.MaxConns = 2 })
	for i := 0; i < 2; i++ {
		if _, err := e.client(t).Status(); err != nil {
			t.Fatal(err)
		}
	}
	c3, err := Dial(e.sock)
	if err != nil {
		return // refused outright is fine too
	}
	defer c3.Close()
	if _, err := c3.Status(); err == nil {
		t.Fatal("connection beyond MaxConns was served")
	}
}

func TestGetWithholdsSecretWhenAuditFails(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	// Another writer moved the machine counter past the agent's vault (R20):
	// the agent's Save after the audit append now fails with ErrStale, so
	// the reveal cannot be anchored.
	for i := 0; i < 2; i++ {
		if _, err := e.ctr.Increment(); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := c.Call(Request{Op: "reveal-field", Args: map[string]string{"name": "github"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || resp.Secret != nil || strings.Contains(string(resp.Data), "hunter2") {
		t.Fatalf("secret released without an anchored audit record: %+v", resp)
	}
}

func TestSecretSplicedEncoding(t *testing.T) {
	var buf bytes.Buffer
	if err := writeResponse(&buf, Response{OK: true, Data: json.RawMessage(`{"a":1}`), Secret: []byte("s3cr\"et\n")}); err != nil {
		t.Fatal(err)
	}
	var r Response
	if err := json.Unmarshal(buf.Bytes(), &r); err != nil || !r.OK || string(r.Secret) != "s3cr\"et\n" || string(r.Data) != `{"a":1}` {
		t.Fatalf("round trip: %+v %v (%s)", r, err, buf.Bytes())
	}
	buf.Reset()
	writeRequest(&buf, Request{Op: "unlock", Secret: []byte("pw")})
	var q Request
	if err := json.Unmarshal(buf.Bytes(), &q); err != nil || string(q.Secret) != "pw" || q.Op != "unlock" {
		t.Fatalf("request round trip: %+v %v", q, err)
	}
}

// testKey is a PEM private-key block around s: ssh-key items need a value
// of kind ssh-private-key.
func testKey(s string) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte(s)})
}

// put takes the v1 type names, a field list with kinds and levels, and
// every value as a part; a value its kind refuses is refused before the
// prompt; From keeps a value under a new name and kind.
func TestPutFieldList(t *testing.T) {
	p := &countingPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	m, err := c.Put(PutArgs{Name: "web", Type: "password", Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelSecret),
		fs("memo", vault.KindMultiline, vault.LevelPlain)}},
		map[string][]byte{"username": []byte("alice"), "password": []byte("pw"), "memo": []byte("a\nb")}, nil, nil)
	if err != nil || m.Type != "login" {
		t.Fatalf("Put: %+v %v", m, err)
	}
	if len(m.Fields) != 3 || m.Plain("username") != "alice" || m.Plain("memo") != "a\nb" || m.Plain("password") != "" {
		t.Fatalf("Fields: %+v (the password value must not be there)", m.Fields)
	}
	it, err := e.srv.v.Get(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := it.Field("password"); f.Level != vault.LevelSecret || f.Kind != vault.KindPassword {
		t.Fatalf("password field: %+v", f)
	}
	n := p.count()
	if _, err := putMain(c, PutArgs{Name: "k", Type: "ssh-key"}, []byte("not a PEM key")); !errors.Is(err, ErrBadRequest) ||
		!strings.Contains(err.Error(), "PEM") {
		t.Fatalf("bad ssh key: %v", err)
	}
	if _, err := c.Put(PutArgs{ID: m.ID, Type: "nonsense"}, nil, nil, nil); err == nil {
		t.Fatal("unknown type accepted")
	}
	if p.count() != n {
		t.Fatal("prompted for a refused put")
	}
	// A type change keeping the password as the note's body; url dropped.
	if _, err := c.Put(PutArgs{ID: m.ID, Type: "note", Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain),
		{Name: "body", Kind: "multiline", Level: "secret", From: "password"}}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if s, err := c.Get("web"); err != nil || string(s) != "pw" {
		t.Fatalf("Get after type change: %q %v", s, err)
	}
	sh, _ := c.Show("web")
	if sh.Type != "secure-note" || len(sh.Fields) != 2 || sh.Plain("username") != "alice" {
		t.Fatalf("after type change: %+v", sh)
	}
}

// Rulings c5/c7: requests certain to fail are refused before the prompt.
func TestCertainFailuresRefusedBeforePrompt(t *testing.T) {
	p := &countingPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	plain := func(n string) vault.Field { return vault.Field{Name: n, Kind: vault.KindText, Level: vault.LevelPlain} }
	// An api-token without its Main field (a migrated v1 item whose secret
	// was empty).
	if err := e.srv.v.Put(vault.Item{Name: "nomain", Type: vault.TypeAPIToken, Fields: []vault.Field{plain("url")}},
		map[string][]byte{"url": []byte("https://x.test")}); err != nil {
		t.Fatal(err)
	}
	// An item at the field limit.
	var many []vault.Field
	vals := map[string][]byte{}
	for i := 0; i < vault.MaxFields; i++ {
		n := fmt.Sprintf("f%d", i)
		many, vals[n] = append(many, plain(n)), []byte("v")
	}
	if err := e.srv.v.Put(vault.Item{Name: "full", Type: vault.TypeCustom, Fields: many}, vals); err != nil {
		t.Fatal(err)
	}
	if _, err := putMain(c, PutArgs{Name: "tok", Type: "token"}, []byte("not a key")); err != nil {
		t.Fatal(err)
	}
	full, _ := c.Show("full")
	tok, _ := c.Show("tok")
	n := p.count()
	if _, err := c.Get("nomain"); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "no field") {
		t.Fatalf("get of an item without its Main field: %v", err)
	}
	if _, err := putMain(c, PutArgs{ID: full.ID}, nil, map[string]string{"one-more": "v"}); err == nil {
		t.Fatal("field 129 accepted")
	}
	// A type change whose kept secret's kind the new kind may not fit
	// (judged by kinds only, never by the value: TestKeptSecretJudgedByKindOnly).
	for ty, f := range map[string]FieldSpec{
		"ssh-key": {Name: "private-key", Kind: "ssh-private-key", Level: "secret", From: "token"},
		"file":    {Name: "file", Kind: "file", Level: "secret", From: "token", FileName: "f"},
	} {
		if _, err := c.Put(PutArgs{ID: tok.ID, Type: ty, Fields: []FieldSpec{f}}, nil, nil, nil); err == nil {
			t.Fatalf("type change to %s accepted", ty)
		}
	}
	if got := p.count(); got != n {
		t.Fatalf("prompted %d times for requests refused anyway", got-n)
	}
	if s, err := c.Get("tok"); err != nil || string(s) != "not a key" {
		t.Fatalf("token after refused changes: %q %v", s, err)
	}
}

// Unlocking a v1 vault (testdata from internal/vault) migrates it; backup
// works straight away (the agent saves before backing up).
func TestBackupRightAfterV1Unlock(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	for _, f := range []string{"vault.coffer", "counter2.json"} {
		b, err := os.ReadFile(filepath.Join("..", "vault", "testdata", "v1", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(e.dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := e.client(t)
	if _, err := c.Unlock([]byte("v1 fixture passphrase")); err != nil {
		t.Fatalf("Unlock v1 vault: %v", err)
	}
	if err := c.Backup(filepath.Join(t.TempDir(), "b.cofferbak")); err != nil {
		t.Fatalf("Backup right after a v1 unlock: %v", err)
	}
	if s, err := c.Get("tok"); err != nil || string(s) != "fixture token" {
		t.Fatalf("Get migrated token: %q %v", s, err)
	}
	if ev, ok := lastOfKind(e.events(t), audit.KindUnlock); !ok || !strings.Contains(ev.Method, "items migrated") {
		t.Fatalf("unlock entry: %+v", ev)
	}
}

// Scan finding (validation oracle): before the prompt, a secret kept value
// is judged by its kind only, never decrypted or validated. Two secrets of
// the same kind, one a valid card number and one not, get the same answer
// for the same type change; a change the old kind may not fit is refused
// unprompted for both, one it always fits reaches the prompt for both.
func TestKeptSecretJudgedByKindOnly(t *testing.T) {
	p := &countingPresence{}
	e := newEnv(t, p, 0)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range []string{"4111111111111111", "not a card"} {
		m, err := putMain(c, PutArgs{Name: "tok-" + s[:3], Type: "token"}, []byte(s))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, m.ID)
	}
	var errs []string
	asCard := []FieldSpec{{Name: "number", Kind: "card-number", Level: "secret", From: "token"}}
	asNote := []FieldSpec{{Name: "body", Kind: "multiline", Level: "secret", From: "token"}}
	for _, id := range ids {
		n := p.count()
		_, err := c.Put(PutArgs{ID: id, Type: "card", Fields: asCard}, nil, nil, nil) // password -> card-number: not a superset
		if err == nil || p.count() != n {
			t.Fatalf("password->card-number: err %v, prompts %d", err, p.count()-n)
		}
		errs = append(errs, err.Error())
	}
	if errs[0] != errs[1] {
		t.Fatalf("answers depend on the secret value:\n %s\n %s", errs[0], errs[1])
	}
	for _, id := range ids {
		n := p.count()
		if _, err := c.Put(PutArgs{ID: id, Type: "note", Fields: asNote}, nil, nil, nil); err != nil || p.count() != n+1 { // password -> multiline
			t.Fatalf("password->multiline: err %v, prompts %d", err, p.count()-n)
		}
	}
}

func TestKindAccepts(t *testing.T) {
	for _, tc := range []struct {
		to, from vault.FieldKind
		want     bool
	}{
		{vault.KindText, vault.KindText, true},
		{vault.KindMultiline, vault.KindPassword, true},
		{vault.KindPassword, vault.KindMultiline, true},
		{vault.KindPassword, vault.KindSSHPrivateKey, true},
		{vault.KindText, vault.KindURL, true},
		{vault.KindText, vault.KindPIN, true},
		{vault.KindText, vault.KindMultiline, false},
		{vault.KindText, vault.KindPassword, false},
		{vault.KindCardNumber, vault.KindPassword, false},
		{vault.KindSSHPrivateKey, vault.KindPassword, false},
		{vault.KindMultiline, vault.KindFile, false},
		{vault.KindFile, vault.KindPassword, false},
		{vault.KindFile, vault.KindFile, true},
	} {
		if got := kindAccepts(tc.to, tc.from); got != tc.want {
			t.Errorf("kindAccepts(%s, %s) = %v", tc.to, tc.from, got)
		}
	}
}
