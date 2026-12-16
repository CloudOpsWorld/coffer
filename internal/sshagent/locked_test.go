package sshagent_test

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/sshagent"
	"coffer/internal/vault"
)

var cheapLockKDF = func(s *agent.Server) { s.LockKDF = vault.LockKDF{Memory: 8192, Time: 1, Threads: 1} }

// putLockedKey stores an ssh-key item "vaulted" whose private key is
// locked (item lock), and returns its public key and id.
func putLockedKey(t *testing.T, e *env) (ssh.PublicKey, string) {
	t.Helper()
	priv, line, err := sshagent.Generate(sshagent.KindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	c, err := agent.Dial(e.ctrl)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	m, err := c.Put(agent.PutArgs{Name: "vaulted", Type: "ssh-key", Fields: []agent.FieldSpec{
		{Name: "private-key", Kind: "ssh-private-key", Level: "locked"},
		{Name: "public-key", Kind: "ssh-public-key", Level: "plain"}}},
		map[string][]byte{"private-key": priv, "public-key": []byte(line)}, nil, []byte("orchid-tandem-42!"))
	if err != nil {
		t.Fatalf("put locked key: %v", err)
	}
	pub, err := sshagent.ParsePublic(line)
	if err != nil {
		t.Fatal(err)
	}
	return pub, m.ID
}

func TestListSkipsLockedKey(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil, cheapLockKDF)
	e.unlock(t)
	lockedPub, _ := putLockedKey(t, e)
	prompts := e.p.count() // the put's own prompt
	keys, err := e.sshClient(t).List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 2 {
		t.Fatalf("List returned %d keys, want the 2 usable ones: %v", len(keys), keys)
	}
	for _, k := range keys {
		if k.Comment == "vaulted" || string(k.Marshal()) == string(lockedPub.Marshal()) {
			t.Fatalf("locked key offered: %v", k)
		}
	}
	if e.p.count() != prompts {
		t.Fatal("List prompted for presence")
	}
}

func TestSignLockedKeyRefusedAndAudited(t *testing.T) {
	e := newEnv(t, &countingPresence{}, nil, cheapLockKDF)
	e.unlock(t)
	lockedPub, id := putLockedKey(t, e)
	prompts := e.p.count() // the put's own prompt
	_, err := e.sshClient(t).Sign(lockedPub, []byte("data"))
	if err == nil {
		t.Fatal("a locked key signed")
	}
	if e.p.count() != prompts {
		t.Fatalf("a locked key refusal prompted (%d -> %d)", prompts, e.p.count())
	}
	ev, ok := lastOfKind(e.events(t), audit.KindDenied)
	if !ok {
		t.Fatal("no denied entry")
	}
	if ev.ItemID != id || ev.Decision != sshagent.RefusedItemLocked || ev.Field != "private-key" ||
		ev.Action != audit.ActionSSHSign || ev.Key != ssh.FingerprintSHA256(lockedPub) {
		t.Fatalf("refusal entry wrong: %+v", ev)
	}
	// The usable keys still sign.
	if _, err := e.sshClient(t).Sign(e.edPub, []byte("data")); err != nil {
		t.Fatalf("ed sign after a refusal: %v", err)
	}
}

// A key migrated from v1 ("deploy": secret private key, plain public key
// and comment, custom extras) is offered and signs.
func TestSSHListsMigratedKey(t *testing.T) {
	var deployLine string
	e := newEnv(t, &countingPresence{}, func(v *vault.Vault, _ string) {
		priv, line, err := sshagent.Generate(sshagent.KindEd25519)
		if err != nil {
			t.Fatal(err)
		}
		deployLine = line
		it := vault.Item{Name: "deploy", Type: vault.TypeSSHKey, Fields: []vault.Field{
			{Name: vault.FieldPrivateKey, Kind: vault.KindSSHPrivateKey, Level: vault.LevelSecret},
			{Name: vault.FieldPublicKey, Kind: vault.KindSSHPublicKey, Level: vault.LevelPlain},
			{Name: vault.FieldComment, Kind: vault.KindText, Level: vault.LevelPlain},
		}}
		if err := v.Put(it, map[string][]byte{vault.FieldPrivateKey: priv, vault.FieldPublicKey: []byte(line),
			vault.FieldComment: []byte("ci")}); err != nil {
			t.Fatal(err)
		}
	})
	e.unlock(t)
	pub, err := sshagent.ParsePublic(deployLine)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := e.sshClient(t).List()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, k := range keys {
		found = found || k.Comment == "deploy" && string(k.Marshal()) == string(pub.Marshal())
	}
	if !found {
		t.Fatalf("deploy not listed: %v", keys)
	}
	if _, err := e.sshClient(t).Sign(pub, []byte("x")); err != nil {
		t.Fatalf("sign with the migrated key: %v", err)
	}
}

// appSwitch passes the identity check only while on (the app's dial).
type appSwitch struct{ on atomic.Bool }

func withApp(sw *appSwitch) func(*agent.Server) {
	return func(s *agent.Server) {
		s.AppVerifier = func(string) error {
			if sw.on.Load() {
				return nil
			}
			return errors.New("not the app")
		}
	}
}

// attachApp dials a control connection that passes the identity check and
// attaches it as the app (one ui-events call). It returns the client and
// the newest event seq.
func attachApp(t *testing.T, e *env, sw *appSwitch) (*agent.Client, uint64) {
	t.Helper()
	sw.on.Store(true)
	defer sw.on.Store(false)
	c, err := agent.Dial(e.ctrl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	r, err := c.UIEvents(^uint64(0))
	if err != nil {
		t.Fatal(err)
	}
	return c, r.Seq
}

// appUnlockKey stores the locked key "vaulted" with one-use unlock on.
func appUnlockKey(t *testing.T, e *env) ssh.PublicKey {
	t.Helper()
	pub, _ := putLockedKey(t, e)
	c, err := agent.Dial(e.ctrl)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetAppUnlock("vaulted", true); err != nil {
		t.Fatalf("set app-unlock: %v", err)
	}
	return pub
}

func listed(t *testing.T, e *env, pub ssh.PublicKey) bool {
	t.Helper()
	keys, err := e.sshClient(t).List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for _, k := range keys {
		if string(k.Marshal()) == string(pub.Marshal()) {
			return true
		}
	}
	return false
}

// A locked key with one-use unlock is offered only while the app is
// attached (else ssh would try a key nobody can approve).
func TestListOffersAppUnlockKey(t *testing.T) {
	sw := &appSwitch{}
	e := newEnv(t, &countingPresence{}, nil, cheapLockKDF, withApp(sw))
	e.unlock(t)
	pub := appUnlockKey(t, e)
	if listed(t, e, pub) {
		t.Fatal("app-unlock key offered with no app attached")
	}
	app, _ := attachApp(t, e, sw)
	if !listed(t, e, pub) {
		t.Fatal("app-unlock key not offered while the app is attached")
	}
	app.Close()
	deadline := time.Now().Add(5 * time.Second)
	for listed(t, e, pub) {
		if time.Now().After(deadline) {
			t.Fatal("app-unlock key still offered after the app left")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// End to end over the SSH socket: the signature waits for the app, the
// app answers with the lock password, and the signature verifies.
func TestSignAppUnlockKeyThroughApp(t *testing.T) {
	sw := &appSwitch{}
	e := newEnv(t, &countingPresence{}, nil, cheapLockKDF, withApp(sw))
	e.unlock(t)
	pub := appUnlockKey(t, e)
	app, after := attachApp(t, e, sw)
	type result struct {
		sig *ssh.Signature
		err error
	}
	done := make(chan result, 1)
	go func() {
		sig, err := e.sshClient(t).Sign(pub, []byte("data"))
		done <- result{sig, err}
	}()
	var req *agent.UnlockRequest
	for deadline := time.Now().Add(10 * time.Second); req == nil && time.Now().Before(deadline); {
		r, err := app.UIEvents(after)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range r.Events {
			if ev.Kind == "unlock-request" && ev.Unlock != nil {
				req = ev.Unlock
			}
		}
		after = r.Seq
	}
	if req == nil {
		t.Fatal("no unlock-request event")
	}
	if req.Channel != "ssh" || req.Field != "private-key" {
		t.Fatalf("request wrong: %+v", req)
	}
	if err := app.UnlockOnce(req.ID, []byte("orchid-tandem-42!")); err != nil {
		t.Fatalf("unlock-once: %v", err)
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("sign: %v", res.err)
	}
	if err := pub.Verify([]byte("data"), res.sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}
