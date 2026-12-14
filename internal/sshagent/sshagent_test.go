package sshagent_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	xagent "golang.org/x/crypto/ssh/agent"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/ipc"
	"coffer/internal/ipc/ipctest"
	"coffer/internal/policy"
	"coffer/internal/sshagent"
	"coffer/internal/vault"
)

var pass = []byte("correct horse battery staple")

// countingPresence approves (or denies) and counts prompts. With delay it
// answers after that long; with block it waits for ctx to be cancelled
// (then closes cancelled). entered, if set, is signalled on each prompt.
type countingPresence struct {
	mu        sync.Mutex
	deny      bool
	delay     time.Duration
	block     bool
	entered   chan struct{}
	cancelled chan struct{}
	n         int
	prompts   []hw.Prompt
}

func (p *countingPresence) Confirm(ctx context.Context, pr hw.Prompt) error {
	p.mu.Lock()
	p.n++
	p.prompts = append(p.prompts, pr)
	p.mu.Unlock()
	if p.entered != nil {
		p.entered <- struct{}{}
	}
	if p.block {
		select {
		case <-ctx.Done():
			close(p.cancelled)
			return hw.ErrUnavailable
		case <-time.After(10 * time.Second):
			return hw.ErrDenied
		}
	}
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	if p.deny {
		return hw.ErrDenied
	}
	return nil
}

func (p *countingPresence) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.n }

func (p *countingPresence) last() hw.Prompt {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.prompts[len(p.prompts)-1]
}

type env struct {
	vaultPath      string
	dir, logPath   string
	ctrl, sshSock  string
	edPub, rsaPub  ssh.PublicKey
	edLine, rsaLin string
	p              *countingPresence
}

// endpoint returns a fresh endpoint: a pipe name on Windows, else a socket
// in a short directory (t.TempDir can exceed sun_path on macOS).
func endpoint(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		b := make([]byte, 6)
		rand.Read(b)
		return `\\.\pipe\coffer-sshtest-` + name + "-" + hex.EncodeToString(b)
	}
	return filepath.Join(ipctest.Dir(t), "s", name+".sock")
}

func rsaPKCS1(t *testing.T) []byte {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// newEnv creates a vault with a password item, an ed25519 ssh-key item
// ("ed", generated) and an RSA ssh-key item ("rsa", imported from PKCS#1),
// and serves it with an SSH agent endpoint. extra may add items; it runs
// before "ed" is stored and gets ed's public key line. opts adjust the Server.
func newEnv(t *testing.T, p *countingPresence, extra func(v *vault.Vault, edLine string), opts ...func(*agent.Server)) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{dir: dir, logPath: filepath.Join(dir, "audit.log"), p: p}
	be, ctr := soft.NewFakeHardware(), soft.NewCounter(dir)
	vp := filepath.Join(dir, "vault.coffer")
	e.vaultPath = vp
	v, rk, err := vault.Create(vp, pass, be, ctr)
	if err != nil {
		t.Fatal(err)
	}
	rk.Wipe()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(v.Put(vault.Item{Name: "github", Type: vault.TypeLogin, Fields: []vault.Field{{Name: "password", Kind: vault.KindPassword, Level: vault.LevelSecret}}},
		map[string][]byte{"password": []byte("hunter2")}))
	edPriv, edLine, err := sshagent.Generate(sshagent.KindEd25519)
	must(err)
	if extra != nil {
		extra(v, edLine)
	}
	must(v.Put(sshItem("ed"), sshValues(edLine, edPriv)))
	rsaPriv, rsaLine, err := sshagent.Import(rsaPKCS1(t), nil)
	must(err)
	must(v.Put(sshItem("rsa"), sshValues(rsaLine, rsaPriv)))
	must(v.Save())
	v.Close()
	e.edLine, e.rsaLin = edLine, rsaLine
	e.edPub, err = sshagent.ParsePublic(edLine)
	must(err)
	e.rsaPub, err = sshagent.ParsePublic(rsaLine)
	must(err)

	e.ctrl, e.sshSock = endpoint(t, "ctl"), endpoint(t, "ssh")
	l, err := ipc.Listen(e.ctrl)
	must(err)
	srv := &agent.Server{Vault: vp, Log: e.logPath, Listener: l, SSHSocket: e.sshSock,
		Backend: be, Presence: p, Counter: ctr}
	for _, o := range opts {
		o(srv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		// Final audit writes past Serve's bounded wait end and close the
		// audit log before the directory is removed (Windows).
		if !srv.WaitStopped(30 * time.Second) {
			t.Errorf("the stopped agent's final audit writes did not end: the audit log is still open")
		}
	})
	// Wait until the SSH endpoint is up (it is opened inside Serve).
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := ipc.Dial(e.sshSock)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ssh endpoint not up: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return e
}

func (e *env) unlock(t *testing.T) {
	t.Helper()
	c, err := agent.Dial(e.ctrl)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
}

func (e *env) sshClient(t *testing.T) xagent.ExtendedAgent {
	t.Helper()
	c, err := ipc.Dial(e.sshSock)
	if err != nil {
		t.Fatalf("dial ssh endpoint: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return xagent.NewClient(c)
}

func (e *env) events(t *testing.T) []audit.Event {
	t.Helper()
	b, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	var out []audit.Event
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("log line: %v", err)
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

func TestListShowsOnlySSHKeys(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	keys, err := e.sshClient(t).List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("List returned %d keys, want 2 (ssh-key items only): %v", len(keys), keys)
	}
	got := map[string]string{}
	for _, k := range keys {
		got[k.Comment] = string(k.Marshal())
	}
	if got["ed"] != string(e.edPub.Marshal()) || got["rsa"] != string(e.rsaPub.Marshal()) {
		t.Fatalf("List keys/comments wrong: %v", keys)
	}
	if e.p.count() != 0 {
		t.Fatalf("List prompted for presence")
	}
}

func TestSignEd25519VerifiesWithPublic(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	data := []byte("session data to sign")
	sig, err := e.sshClient(t).Sign(e.edPub, data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := e.edPub.Verify(data, sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	// Unbound: the prompt says the destination is unknown (V-AB-01).
	if e.p.count() != 1 || !strings.HasSuffix(e.p.prompts[0].Item, " ed") ||
		!strings.Contains(e.p.prompts[0].Item, "no session-bind") || e.p.prompts[0].Reason != "ssh sign (host unknown)" {
		t.Fatalf("want one presence prompt for item ed, got %+v", e.p.prompts)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindSSHSign)
	if !ok {
		t.Fatal("no ssh-sign audit event")
	}
	if ev.Item != "ed" || ev.Decision != "allow" || !ev.Keyed || ev.Key != ssh.FingerprintSHA256(e.edPub) || ev.Requester == "" {
		t.Fatalf("ssh-sign event wrong: %+v", ev)
	}
}

func TestSignRSAWithSHA256Flag(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	c := e.sshClient(t)
	data := []byte("rsa data")
	for flag, format := range map[xagent.SignatureFlags]string{
		xagent.SignatureFlagRsaSha256: ssh.KeyAlgoRSASHA256,
		xagent.SignatureFlagRsaSha512: ssh.KeyAlgoRSASHA512,
	} {
		sig, err := c.SignWithFlags(e.rsaPub, data, flag)
		if err != nil {
			t.Fatalf("SignWithFlags(%v): %v", flag, err)
		}
		if sig.Format != format {
			t.Fatalf("flag %v: signature format %q, want %q", flag, sig.Format, format)
		}
		if err := e.rsaPub.Verify(data, sig); err != nil {
			t.Fatalf("flag %v: signature does not verify: %v", flag, err)
		}
	}
}

func TestSignRSASHA1Refused(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	if _, err := e.sshClient(t).Sign(e.rsaPub, []byte("x")); err == nil {
		t.Fatal("ssh-rsa (SHA-1) signature was produced")
	}
	if e.p.count() != 0 {
		t.Fatal("SHA-1 request prompted for presence; it must be refused before")
	}
	if _, ok := lastOfKind(e.events(t), audit.KindSSHSign); ok {
		t.Fatal("refused SHA-1 request recorded as a signature")
	}
	assertRefusalAudited(t, e, signReq(e.rsaPub, 0), sshagent.RefusedSHA1, e.rsaPub)
}

func signReq(k ssh.PublicKey, flags xagent.SignatureFlags) func(c xagent.ExtendedAgent) error {
	return func(c xagent.ExtendedAgent) error {
		_, err := c.SignWithFlags(k, []byte("x"), flags)
		return err
	}
}

// assertRefusalAudited repeats a refused request and checks it is audited
// unkeyed, once (rate limit: one per minute), without rewriting the vault.
func assertRefusalAudited(t *testing.T, e *env, do func(c xagent.ExtendedAgent) error, reason string, k ssh.PublicKey) {
	t.Helper()
	before, err := os.ReadFile(e.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	c := e.sshClient(t)
	for i := 0; i < 5; i++ {
		if err := do(c); err == nil {
			t.Fatal("refused request succeeded")
		}
	}
	n := 0
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindDenied && ev.Decision == reason {
			n++
			if ev.Keyed || ev.Method != audit.KindSSHSign || ev.Key != ssh.FingerprintSHA256(k) || ev.Requester == "" {
				t.Fatalf("refusal event wrong: %+v", ev)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d %q refusal events, want exactly 1 (rate limited)", n, reason)
	}
	after, err := os.ReadFile(e.vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("refusals rewrote the vault file")
	}
}

func TestSignRSAUnknownFlagRefused(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	for _, f := range []xagent.SignatureFlags{xagent.SignatureFlagReserved, 1 << 7} {
		if _, err := e.sshClient(t).SignWithFlags(e.rsaPub, []byte("x"), f); err == nil {
			t.Fatalf("RSA signed with only flag %#x (SHA-1)", f)
		}
	}
	if e.p.count() != 0 {
		t.Fatal("prompted")
	}
}

func TestSignDeniedByPresence(t *testing.T) {
	e := newEnv(t, &countingPresence{deny: true}, nil)
	e.unlock(t)
	if _, err := e.sshClient(t).Sign(e.edPub, []byte("x")); err == nil {
		t.Fatal("Sign succeeded although presence was denied")
	}
	evs := e.events(t)
	if _, ok := lastOfKind(evs, audit.KindSSHSign); ok {
		t.Fatal("denied sign recorded as ssh-sign")
	}
	ev, ok := lastOfKind(evs, audit.KindDenied)
	if !ok || ev.Item != "ed" || ev.Decision != "denied" || ev.Method != audit.KindSSHSign || ev.Key != ssh.FingerprintSHA256(e.edPub) {
		t.Fatalf("denied event wrong: %+v (found %v)", ev, ok)
	}
}

func TestSignWhileLocked(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	c := e.sshClient(t)
	keys, err := c.List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("locked List = %v, %v; want empty, nil", keys, err)
	}
	if _, err := c.Sign(e.edPub, []byte("x")); err == nil {
		t.Fatal("Sign succeeded while locked")
	}
	if e.p.count() != 0 {
		t.Fatal("prompted while locked")
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Decision != "locked" || ev.Method != audit.KindSSHSign || ev.Key != ssh.FingerprintSHA256(e.edPub) {
		t.Fatalf("locked denial not audited: %+v (found %v)", ev, ok)
	}
	assertRefusalAudited(t, e, signReq(e.edPub, 0), sshagent.RefusedLocked, e.edPub)
}

func TestSignRefusesMismatchedItem(t *testing.T) {
	// Item "evil" (stored before "ed") advertises ed's public key but holds a
	// different private key: it must be skipped, never used, and ed must
	// still sign.
	e := newEnv(t, &countingPresence{}, func(v *vault.Vault, edLine string) {
		priv, _, err := sshagent.Generate(sshagent.KindEd25519)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Put(sshItem("evil"), sshValues(edLine, priv)); err != nil {
			t.Fatal(err)
		}
	})
	e.unlock(t)
	data := []byte("x")
	sig, err := e.sshClient(t).Sign(e.edPub, data)
	if err != nil {
		t.Fatalf("genuine key blocked by a duplicate advertisement: %v", err)
	}
	if err := e.edPub.Verify(data, sig); err != nil {
		t.Fatalf("signature does not verify with the requested key: %v", err)
	}
	fp := ssh.FingerprintSHA256(e.edPub)
	var mismatch, allow []audit.Event
	for _, ev := range e.events(t) {
		switch {
		case ev.Kind == audit.KindDenied && ev.Decision == sshagent.DecisionMismatch:
			mismatch = append(mismatch, ev)
		case ev.Kind == audit.KindSSHSign:
			allow = append(allow, ev)
		}
	}
	if len(mismatch) != 1 || mismatch[0].Item != "evil" || mismatch[0].Key != fp || !mismatch[0].Keyed {
		t.Fatalf("key-mismatch events: %+v", mismatch)
	}
	if len(allow) != 1 || allow[0].Item != "ed" || allow[0].Decision != "allow" || allow[0].Key != fp {
		t.Fatalf("ssh-sign events: %+v (evil must never be recorded as allowed)", allow)
	}
	if e.p.count() != 2 {
		t.Fatalf("prompts = %d, want 2 (evil, then ed)", e.p.count())
	}
}

func TestUnknownKeyRefused(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	pk, _, _ := ed25519.GenerateKey(rand.Reader)
	spk, _ := ssh.NewPublicKey(pk)
	if _, err := e.sshClient(t).Sign(spk, []byte("x")); err == nil {
		t.Fatal("signed with a key not in the vault")
	}
	if e.p.count() != 0 {
		t.Fatal("unknown key prompted")
	}
	assertRefusalAudited(t, e, signReq(spk, 0), sshagent.RefusedUnknownKey, spk)
}

func TestPromptNotCutByWatchdog(t *testing.T) {
	// ConnTimeout is far shorter than the prompt: the connection must stay
	// up while the request is being handled.
	p := &countingPresence{delay: 600 * time.Millisecond}
	e := newEnv(t, p, nil, func(s *agent.Server) { s.ConnTimeout = 100 * time.Millisecond })
	e.unlock(t)
	data := []byte("slow")
	sig, err := e.sshClient(t).Sign(e.edPub, data)
	if err != nil {
		t.Fatalf("Sign during a long prompt: %v", err)
	}
	if err := e.edPub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}
}

func TestIdleSSHConnClosed(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil, func(s *agent.Server) { s.ConnTimeout = 100 * time.Millisecond })
	e.unlock(t)
	c := e.sshClient(t)
	time.Sleep(500 * time.Millisecond)
	if _, err := c.List(); err == nil {
		t.Fatal("idle connection still served after ConnTimeout")
	}
}

func TestDisconnectCancelsPrompt(t *testing.T) {
	p := &countingPresence{block: true, entered: make(chan struct{}, 1), cancelled: make(chan struct{})}
	e := newEnv(t, p, nil)
	e.unlock(t)
	conn, err := ipc.Dial(e.sshSock)
	if err != nil {
		t.Fatal(err)
	}
	go xagent.NewClient(conn).Sign(e.edPub, []byte("x"))
	select {
	case <-p.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no prompt")
	}
	conn.Close()
	select {
	case <-p.cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("prompt not cancelled after the client disconnected")
	}
}

func TestSSHRequestDeadline(t *testing.T) {
	p := &countingPresence{block: true, cancelled: make(chan struct{})}
	e := newEnv(t, p, nil, func(s *agent.Server) { s.SSHRequestTimeout = 300 * time.Millisecond })
	e.unlock(t)
	start := time.Now()
	if _, err := e.sshClient(t).Sign(e.edPub, []byte("x")); err == nil {
		t.Fatal("Sign succeeded past the request deadline")
	}
	select {
	case <-p.cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("prompt not cancelled at the request deadline")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("request took %v", d)
	}
}

func TestSSHConnCapSeparate(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil, func(s *agent.Server) { s.SSHMaxConns = 2; s.MaxConns = 2 })
	time.Sleep(200 * time.Millisecond) // let newEnv's readiness probe connection be released
	e.unlock(t)                        // control connection works regardless of SSH load
	var held []xagent.ExtendedAgent
	for i := 0; i < 2; i++ {
		c := e.sshClient(t)
		if _, err := c.List(); err != nil {
			t.Fatalf("ssh conn %d: %v", i, err)
		}
		held = append(held, c)
	}
	if _, err := e.sshClient(t).List(); err == nil {
		t.Fatal("third SSH connection served over SSHMaxConns=2")
	}
	c, err := agent.Dial(e.ctrl)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Status(); err != nil {
		t.Fatalf("control connection refused while SSH is at its cap: %v", err)
	}
}

func TestAddNotSupported(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	c := e.sshClient(t)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(xagent.AddedKey{PrivateKey: k}); err == nil {
		t.Fatal("Add accepted")
	}
	if err := c.Remove(e.edPub); err == nil {
		t.Fatal("Remove accepted")
	}
	if err := c.RemoveAll(); err == nil {
		t.Fatal("RemoveAll accepted")
	}
	if err := c.Lock([]byte("p")); err == nil {
		t.Fatal("Lock accepted")
	}
	if err := c.Unlock([]byte("p")); err == nil {
		t.Fatal("Unlock accepted")
	}
	if keys, _ := c.List(); len(keys) != 2 {
		t.Fatalf("keys changed: %v", keys)
	}
	// Direct: the errors say what to do.
	a := sshagent.New(context.Background(), nil, policy.Requester{})
	for _, err := range []error{a.Add(xagent.AddedKey{PrivateKey: k}), a.Remove(e.edPub), a.RemoveAll(), a.Lock(nil), a.Unlock(nil)} {
		if !errors.Is(err, sshagent.ErrNotSupported) {
			t.Fatalf("err = %v, want ErrNotSupported", err)
		}
	}
	if _, err := a.Signers(); !errors.Is(err, sshagent.ErrNotSupported) {
		t.Fatalf("Signers err = %v", err)
	}
	if _, err := a.Extension("other@example.com", nil); !errors.Is(err, xagent.ErrExtensionUnsupported) {
		t.Fatalf("Extension err = %v, want ErrExtensionUnsupported", err)
	}
	if _, err := a.Extension(sshagent.SessionBindExtension, nil); err == nil || errors.Is(err, xagent.ErrExtensionUnsupported) {
		t.Fatalf("malformed session-bind err = %v, want a failure", err)
	}
}

func TestImportEncryptedOpenSSHKey(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(k, "c", []byte("s3cret"))
	if err != nil {
		t.Fatal(err)
	}
	enc := pem.EncodeToMemory(blk)
	if _, _, err := sshagent.Import(enc, nil); !errors.Is(err, sshagent.ErrPassphraseRequired) {
		t.Fatalf("no passphrase: err = %v", err)
	}
	if _, _, err := sshagent.Import(enc, []byte("wrong")); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("wrong passphrase: err = %v", err)
	}
	priv, pub, err := sshagent.Import(enc, []byte("s3cret"))
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(priv) // stored form is unencrypted OpenSSH
	if err != nil {
		t.Fatalf("stored key does not parse unencrypted: %v", err)
	}
	if !bytes.Contains(priv, []byte("BEGIN OPENSSH PRIVATE KEY")) {
		t.Fatalf("stored key is not OpenSSH PEM")
	}
	want, _ := ssh.NewPublicKey(k.Public())
	if pub != strings.TrimSpace(string(ssh.MarshalAuthorizedKey(want))) || !bytes.Equal(signer.PublicKey().Marshal(), want.Marshal()) {
		t.Fatalf("public key mismatch: %q", pub)
	}
	// PKCS#8 also accepted.
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if _, pub8, err := sshagent.Import(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil); err != nil || pub8 != pub {
		t.Fatalf("PKCS#8 import: %v %q", err, pub8)
	}
	if _, pubP, err := sshagent.Import(priv, []byte("ignored")); err != nil || pubP != pub {
		t.Fatalf("passphrase for an unencrypted key: %v %q", err, pubP)
	}
	encP8 := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x00}})
	if _, _, err := sshagent.Import(encP8, []byte("s3cret")); !errors.Is(err, sshagent.ErrUnsupportedKey) || !strings.Contains(err.Error(), "ssh-keygen -p -f") {
		t.Fatalf("encrypted PKCS#8: err = %v, want ErrUnsupportedKey with conversion hint", err)
	}
	if _, _, err := sshagent.Import([]byte("garbage"), nil); err == nil {
		t.Fatal("garbage imported")
	}
}

func TestGenerateKinds(t *testing.T) {
	for _, kind := range []string{sshagent.KindEd25519, sshagent.KindECDSAP256, sshagent.KindRSA4096} {
		priv, pub, err := sshagent.Generate(kind)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		s, err := ssh.ParsePrivateKey(priv)
		if err != nil {
			t.Fatalf("%s: stored key: %v", kind, err)
		}
		pk, err := sshagent.ParsePublic(pub)
		if err != nil || !bytes.Equal(pk.Marshal(), s.PublicKey().Marshal()) {
			t.Fatalf("%s: public %q does not match private: %v", kind, pub, err)
		}
	}
	if _, _, err := sshagent.Generate("dsa"); err == nil {
		t.Fatal("dsa generated")
	}
}

func TestSSHEndpointInUseRefused(t *testing.T) {
	dir := t.TempDir()
	sock := endpoint(t, "busy")
	held, err := ipc.Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if runtime.GOOS != "windows" {
		go func() { // keep the socket live so it is not taken as stale
			for {
				c, err := held.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}
	ctl, err := ipc.Listen(endpoint(t, "ctl"))
	if err != nil {
		t.Fatal(err)
	}
	be, ctr := soft.NewFakeHardware(), soft.NewCounter(dir)
	srv := &agent.Server{Vault: filepath.Join(dir, "v"), Listener: ctl, SSHSocket: sock,
		Backend: be, Presence: &countingPresence{}, Counter: ctr}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(context.Background()) }()
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("Serve started although the SSH endpoint is held")
		}
		if runtime.GOOS == "windows" && !strings.Contains(err.Error(), "Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled") {
			t.Fatalf("error does not tell how to stop the Windows ssh-agent service: %v", err)
		}
		t.Logf("refused: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not refuse")
	}
}

// sshTool finds an OpenSSH client tool. On Windows only the native
// Win32-OpenSSH build speaks to named pipes (Git's msys ssh-add does not).
func sshTool(name string) string {
	if runtime.GOOS == "windows" {
		p := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", name+".exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
		return ""
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	return p
}

func TestRealSSHClient(t *testing.T) {
	sshAdd := sshTool("ssh-add")
	if sshAdd == "" {
		t.Skip("ssh-add not available")
	}
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	env := append(os.Environ(), "SSH_AUTH_SOCK="+e.sshSock)

	cmd := exec.Command(sshAdd, "-L")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	t.Logf("ssh-add -L:\n%s", out)
	if err != nil {
		t.Fatalf("ssh-add -L: %v", err)
	}
	for _, want := range []string{e.edLine, e.rsaLin} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("ssh-add -L output lacks %q", want)
		}
	}

	// A real signature through the agent: ssh-keygen -Y sign with a public
	// key file signs via SSH_AUTH_SOCK (RSA uses rsa-sha2-512).
	keygen := sshTool("ssh-keygen")
	if keygen == "" {
		t.Log("ssh-keygen not available: signing round trip skipped")
		return
	}
	for _, k := range []struct{ name, line string }{{"ed", e.edLine}, {"rsa", e.rsaLin}} {
		pubFile := filepath.Join(e.dir, k.name+".pub")
		msg := filepath.Join(e.dir, k.name+".msg")
		if err := os.WriteFile(pubFile, []byte(k.line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(msg, []byte("hello "+k.name), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(keygen, "-Y", "sign", "-f", pubFile, "-n", "file", msg)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		t.Logf("ssh-keygen -Y sign (%s): %s", k.name, out)
		if err != nil {
			t.Fatalf("ssh-keygen -Y sign %s: %v", k.name, err)
		}
		allowed := filepath.Join(e.dir, "allowed")
		if err := os.WriteFile(allowed, []byte("me "+k.line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		verify := exec.Command(keygen, "-Y", "verify", "-f", allowed, "-I", "me", "-n", "file", "-s", msg+".sig")
		verify.Stdin = bytes.NewReader([]byte("hello " + k.name))
		out, err = verify.CombinedOutput()
		t.Logf("ssh-keygen -Y verify (%s): %s", k.name, out)
		if err != nil {
			t.Fatalf("verify %s: %v", k.name, err)
		}
	}
	if n := e.p.count(); n != 2 {
		t.Fatalf("presence prompts = %d, want 2 (one per signature)", n)
	}
}

// sshItem is an ssh-key item with a private and a public key (sshValues).
func sshItem(name string) vault.Item {
	return vault.Item{Name: name, Type: vault.TypeSSHKey, Fields: []vault.Field{
		{Name: vault.FieldPrivateKey, Kind: vault.KindSSHPrivateKey, Level: vault.LevelSecret},
		{Name: vault.FieldPublicKey, Kind: vault.KindSSHPublicKey, Level: vault.LevelPlain},
	}}
}

func sshValues(pub string, priv []byte) map[string][]byte {
	return map[string][]byte{vault.FieldPrivateKey: priv, vault.FieldPublicKey: []byte(pub)}
}
