package sshagent_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	xagent "golang.org/x/crypto/ssh/agent"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/sshagent"
)

// hostKey is a fake SSH server host key.
type hostKey struct{ signer ssh.Signer }

func newHostKey(t *testing.T) hostKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return hostKey{s}
}

func (h hostKey) fp() string { return ssh.FingerprintSHA256(h.signer.PublicKey()) }

// bindMsg builds a session-bind@openssh.com body (PROTOCOL.agent); with
// forge the signature is over another session id.
func (h hostKey) bindMsg(t *testing.T, forwarding, forge bool) []byte {
	t.Helper()
	sid := make([]byte, 32)
	rand.Read(sid)
	signed := sid
	if forge {
		signed = append([]byte{sid[0] ^ 1}, sid[1:]...) // always differs from sid
	}
	sig, err := h.signer.Sign(rand.Reader, signed)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Marshal(struct {
		HostKey    []byte
		SessionID  []byte
		Signature  []byte
		Forwarding bool
	}{h.signer.PublicKey().Marshal(), sid, ssh.Marshal(sig), forwarding})
}

// setGrace gives item "ed" a grace window of 60 minutes.
func (e *env) setGrace(t *testing.T) {
	t.Helper()
	c, err := agent.Dial(e.ctrl)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m, err := c.Show("ed")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Put(agent.PutArgs{ID: m.ID, Policy: "grace", GraceMinutes: 60}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func (e *env) signTwice(t *testing.T, c xagent.ExtendedAgent) int {
	t.Helper()
	before := e.p.count()
	for i := 0; i < 2; i++ {
		sig, err := c.Sign(e.edPub, []byte("data"))
		if err != nil {
			t.Fatalf("sign %d: %v", i, err)
		}
		if err := e.edPub.Verify([]byte("data"), sig); err != nil {
			t.Fatal(err)
		}
	}
	return e.p.count() - before
}

// P5: no session-bind, no grace: every signature is prompted.
func TestUnboundConnectionNeverGraced(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	e.setGrace(t)
	if n := e.signTwice(t, e.sshClient(t)); n != 2 {
		t.Fatalf("unbound: %d prompts, want 2", n)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindSSHSign)
	if ev.Method != "presence; no session-bind" {
		t.Fatalf("method %q", ev.Method)
	}
}

// P5: a connection bound (validly, not forwarded) gets grace, and the
// prompt and audit entry name the destination host key.
func TestBoundLocalConnectionGraced(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	e.setGrace(t)
	h := newHostKey(t)
	c := e.sshClient(t)
	if _, err := c.Extension(sshagent.SessionBindExtension, h.bindMsg(t, false, false)); err != nil {
		t.Fatalf("session-bind: %v", err)
	}
	if n := e.signTwice(t, c); n != 1 {
		t.Fatalf("bound: %d prompts, want 1 (second graced)", n)
	}
	pr := e.p.last()
	if !strings.Contains(pr.Item, h.fp()) || pr.Reason != "ssh sign to" {
		t.Fatalf("prompt %+v does not name the host key %s", pr, h.fp())
	}
	ev, _ := lastOfKind(e.events(t), audit.KindSSHSign)
	if ev.Method != "grace; host "+h.fp() {
		t.Fatalf("method %q", ev.Method)
	}
	// The grant exists, but an unbound connection of the same executable
	// may not use it.
	if n := e.signTwice(t, e.sshClient(t)); n != 2 {
		t.Fatalf("unbound after a grant: %d prompts, want 2", n)
	}
}

// P5: a forwarded connection (ssh -A: the forwarding hop's bind, then the
// remote client's own) is always prompted, says FORWARDED and names the
// destination; its approvals record no grant.
func TestForwardedConnectionAlwaysPrompts(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	e.setGrace(t)
	jump, target := newHostKey(t), newHostKey(t)
	c := e.sshClient(t)
	if _, err := c.Extension(sshagent.SessionBindExtension, jump.bindMsg(t, true, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Extension(sshagent.SessionBindExtension, target.bindMsg(t, false, false)); err != nil {
		t.Fatal(err)
	}
	if n := e.signTwice(t, c); n != 2 {
		t.Fatalf("forwarded: %d prompts, want 2", n)
	}
	pr := e.p.last()
	if !strings.HasPrefix(pr.Reason, "FORWARDED") || !strings.Contains(pr.Item, target.fp()) {
		t.Fatalf("forwarded prompt %+v", pr)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindSSHSign)
	if ev.Method != "presence; forwarded, host "+target.fp() {
		t.Fatalf("method %q", ev.Method)
	}
	// No grant was recorded by those approvals: a bound local connection
	// still prompts once.
	c2 := e.sshClient(t)
	if _, err := c2.Extension(sshagent.SessionBindExtension, newHostKey(t).bindMsg(t, false, false)); err != nil {
		t.Fatal(err)
	}
	if n := e.signTwice(t, c2); n != 1 {
		t.Fatalf("local after forwarded: %d prompts, want 1", n)
	}
}

// P5: a bind whose host-key signature does not verify fails, and the
// connection then refuses every signature (no prompt), audited.
func TestInvalidBindRefusesLaterSigns(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	c := e.sshClient(t)
	_, err := c.Extension(sshagent.SessionBindExtension, newHostKey(t).bindMsg(t, false, true))
	if err == nil || errors.Is(err, xagent.ErrExtensionUnsupported) {
		t.Fatalf("forged bind: %v, want an extension failure", err)
	}
	if _, err := c.Sign(e.edPub, []byte("data")); err == nil {
		t.Fatal("signed after an invalid bind")
	}
	if e.p.count() != 0 {
		t.Fatalf("%d prompts after an invalid bind", e.p.count())
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok || ev.Decision != sshagent.RefusedBadBind {
		t.Fatalf("denied event %+v", ev)
	}
	// A second bind after an authentication (non-forwarding) bind is
	// refused as well.
	c2 := e.sshClient(t)
	h := newHostKey(t)
	if _, err := c2.Extension(sshagent.SessionBindExtension, h.bindMsg(t, false, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Extension(sshagent.SessionBindExtension, h.bindMsg(t, false, false)); err == nil {
		t.Fatal("re-bind after an authentication bind accepted")
	}
	if _, err := c2.Sign(e.edPub, []byte("data")); err == nil {
		t.Fatal("signed after a refused re-bind")
	}
}

// P5 / B-11: a key with a restrict-destination constraint is refused with
// SSH_AGENT_FAILURE (never added with the constraint ignored).
func TestRestrictDestinationRefused(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	c := e.sshClient(t)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	err := c.Add(xagent.AddedKey{PrivateKey: k, ConstraintExtensions: []xagent.ConstraintExtension{
		{ExtensionName: "restrict-destination-v00@openssh.com", ExtensionDetails: []byte{0, 0, 0, 0}}}})
	if err == nil {
		t.Fatal("constrained add accepted")
	}
	if keys, _ := c.List(); len(keys) != 2 {
		t.Fatalf("keys changed: %v", keys)
	}
}

// V-AB-01: with a local ssh older than 8.9 a forwarded connection carries
// no forwarding bind, so the far end can bind it itself (is_forwarding=0,
// any host key it holds) and it looks local. A grace grant is therefore
// keyed on the bound destination host key too: approving a signature for
// host A (the attacker's own key, or the user's routine ssh from the
// jump host) never lets a connection bound to host B sign silently.
func TestGraceGrantIsPerHostKey(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil)
	e.unlock(t)
	e.setGrace(t)
	hostA, hostB := newHostKey(t), newHostKey(t)
	bound := func(h hostKey) xagent.ExtendedAgent {
		c := e.sshClient(t)
		if _, err := c.Extension(sshagent.SessionBindExtension, h.bindMsg(t, false, false)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	sign := func(c xagent.ExtendedAgent) int {
		before := e.p.count()
		if _, err := c.Sign(e.edPub, []byte("x")); err != nil {
			t.Fatal(err)
		}
		return e.p.count() - before
	}
	if n := sign(bound(hostA)); n != 1 {
		t.Fatalf("first sign to host A: %d prompts, want 1", n)
	}
	if pr := e.p.last(); !strings.Contains(pr.Item, hostA.fp()) {
		t.Fatalf("prompt %+v does not name the host key it grants for", pr)
	}
	// A self-bound connection to another host key: prompted, and the
	// prompt names that host.
	if n := sign(bound(hostB)); n != 1 {
		t.Fatalf("host B with a grant for host A: %d prompts, want 1", n)
	}
	if pr := e.p.last(); !strings.Contains(pr.Item, hostB.fp()) {
		t.Fatalf("prompt %+v does not name host B", pr)
	}
	// Each host's own grant still applies to new connections bound to it.
	if n := sign(bound(hostA)); n != 0 {
		t.Fatalf("host A again: %d prompts, want 0 (graced)", n)
	}
	if n := sign(bound(hostB)); n != 0 {
		t.Fatalf("host B again: %d prompts, want 0 (graced)", n)
	}
}
