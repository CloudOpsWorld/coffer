package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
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

func endpoint(t *testing.T, dir string) string {
	if runtime.GOOS == "windows" {
		b := make([]byte, 6)
		rand.Read(b)
		return "coffer-agent-test-" + hex.EncodeToString(b)
	}
	return filepath.Join(dir, "s", "agent.sock")
}

// newEnv creates a vault with one password item ("github" = "hunter2") and
// starts a Server on a real ipc listener.
func newEnv(t *testing.T, p hw.Presence, idle time.Duration) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{dir: dir, vaultPath: filepath.Join(dir, "vault.coffer"), logPath: filepath.Join(dir, "audit.log"),
		be: soft.NewFakeHardware(), ctr: soft.NewCounter(dir)}
	v, rk, err := vault.Create(e.vaultPath, pass, e.be, e.ctr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	rk.Wipe()
	if err := v.Put(vault.Item{Name: "github", Type: vault.TypePassword, Fields: map[string]string{"username": "alice"}, Secret: []byte("hunter2")}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save(); err != nil {
		t.Fatal(err)
	}
	v.Close()
	e.sock = endpoint(t, dir)
	l, err := ipc.Listen(e.sock)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	e.srv = &Server{Vault: e.vaultPath, Log: e.logPath, Socket: e.sock, Listener: l,
		Backend: e.be, Presence: p, Counter: e.ctr, IdleTimeout: idle}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return e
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
	resp, err := c.Call(Request{Op: "get", Args: map[string]string{"name": "github", "pid": "1", "exe": "/bin/evil"}})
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
	if runtime.GOOS != "darwin" && rv.Requester == "" || strings.Contains(rv.Requester, "evil") {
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
	resp, err := c.Call(Request{Op: "get", Args: map[string]string{"name": "github"}})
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
	if ev, ok := lastOfKind(e.events(t), audit.KindLock); !ok || ev.Method != "idle" {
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
	m, err := c.Put(PutArgs{Name: "aws", Type: "token", Tags: []string{"cloud", "prod"},
		Fields: map[string]string{"account": "123"}}, []byte("AKIA-secret"))
	if err != nil || m.ID == "" || m.Name != "aws" {
		t.Fatalf("Put: %+v %v", m, err)
	}
	if _, err := c.Put(PutArgs{Name: "aws", Type: "token"}, []byte("x")); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate Put: %v", err)
	}
	items, err := c.List()
	if err != nil || len(items) != 2 {
		t.Fatalf("List: %+v %v", items, err)
	}
	sh, err := c.Show("aws")
	if err != nil || sh.Fields["account"] != "123" || len(sh.Tags) != 2 || sh.Type != "token" {
		t.Fatalf("Show: %+v %v", sh, err)
	}
	// Update keeps the secret when none is sent, and merges fields.
	if _, err := c.Put(PutArgs{ID: m.ID, Fields: map[string]string{"region": "eu"}}, nil); err != nil {
		t.Fatalf("update: %v", err)
	}
	if s, err := c.Get("aws"); err != nil || string(s) != "AKIA-secret" {
		t.Fatalf("Get after update: %q %v", s, err)
	}
	if sh, _ := c.Show(m.ID); sh.Fields["region"] != "eu" || sh.Fields["account"] != "123" || sh.Version != 2 {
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
	if items, _ := c.List(); len(items) != 1 {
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
	rs, err := c.RotateRecovery()
	if err != nil {
		t.Fatalf("RotateRecovery: %v", err)
	}
	rk, err := recovery.Parse(string(rs))
	if err != nil {
		t.Fatalf("returned recovery key does not parse: %v", err)
	}
	// passwd
	newPass := []byte("another long passphrase")
	if err := c.Passwd(newPass); err != nil {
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
}

func TestBackupAndEnrollStub(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if err := c.Backup(filepath.Join(e.dir, "b.cofferbak")); !errors.Is(err, ErrLocked) {
		t.Fatalf("Backup while locked: %v", err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(e.dir, "b.cofferbak")
	if err := c.Backup(out); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Fatalf("backup file: %v", err)
	}
	if _, ok := lastOfKind(e.events(t), audit.KindBackup); !ok {
		t.Fatal("no backup event")
	}
	if err := c.EnrollApprove("123456"); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("EnrollApprove: %v", err)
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
	dir := t.TempDir()
	name := endpoint(t, dir)
	spawned := 0
	var e *env
	spawn := func() error {
		spawned++
		e = newEnvAt(t, name)
		return nil
	}
	c, err := ensureRunning(name, spawn, 5*time.Second)
	if err != nil {
		t.Fatalf("ensureRunning: %v", err)
	}
	c.Close()
	c, err = ensureRunning(name, spawn, 5*time.Second)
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
	t.Cleanup(func() { cancel(); <-done })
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
	if _, err := c.Put(PutArgs{Name: "deploy", Type: "ssh-key", Policy: "grace", GraceMinutes: 10}, []byte("k")); err != nil {
		t.Fatal(err)
	}
	base := p.count() // the put itself was confirmed
	ctx := context.Background()
	use := func(r policy.Requester) {
		t.Helper()
		_, s, err := e.srv.Use(ctx, "deploy", r, audit.KindSSHSign)
		if err != nil {
			t.Fatalf("Use: %v", err)
		}
		secmemWipe(s)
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
	if ev.Method != "grace" {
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
	if _, err := c.Put(PutArgs{Name: "deploy", Type: "ssh-key"}, []byte("key-v1")); err != nil {
		t.Fatal(err)
	}
	before, _ := c.Show("deploy")
	p.set(true)
	// Policy downgrade and secret overwrite refused, item unchanged.
	if _, err := c.Put(PutArgs{ID: before.ID, Policy: "grace", GraceMinutes: 60}, []byte("evil")); !errors.Is(err, ErrDenied) {
		t.Fatalf("put with denied presence: %v", err)
	}
	if err := c.Delete("deploy"); !errors.Is(err, ErrDenied) {
		t.Fatalf("delete with denied presence: %v", err)
	}
	if err := c.Backup(filepath.Join(e.dir, "x.cofferbak")); !errors.Is(err, ErrDenied) {
		t.Fatalf("backup with denied presence: %v", err)
	}
	if err := c.Rekey(); !errors.Is(err, ErrDenied) {
		t.Fatalf("rekey with denied presence: %v", err)
	}
	after, err := c.Show("deploy")
	if err != nil || after.Version != before.Version || after.Policy != before.Policy {
		t.Fatalf("item changed despite denial: %+v -> %+v (%v)", before, after, err)
	}
	p.set(false)
	if s, err := c.Get("deploy"); err != nil || string(s) != "key-v1" {
		t.Fatalf("secret after denied put: %q %v", s, err)
	}
	evs := e.events(t)
	n := 0
	for _, ev := range evs {
		if ev.Kind == audit.KindDenied && ev.Keyed && ev.Decision == "denied" {
			n++
		}
	}
	if n != 4 {
		t.Fatalf("%d keyed denied events, want 4", n)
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
		if _, err := c.Put(a, []byte("x")); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("Put %+v: %v, want ErrBadRequest", a, err)
		}
	}
	p.mu.Lock()
	n := len(p.prompts)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d prompts for invalid requests, want 0", n)
	}
	if _, err := c.Put(PutArgs{Name: "ok", Type: "ssh-key", Policy: "grace", GraceMinutes: 1440}, []byte("x")); err != nil {
		t.Fatalf("valid grace put: %v", err)
	}
}
