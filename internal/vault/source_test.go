package vault

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/secmem"
)

// liveSrc is a source whose private copies it tracks: live counts the
// copies handed to a step that has not returned yet.
type liveSrc struct {
	mu    sync.Mutex
	live  int
	calls int
}

func (s *liveSrc) hand(use func() error) error {
	s.mu.Lock()
	s.live++
	s.calls++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.live--
		s.mu.Unlock()
	}()
	return use()
}

func (s *liveSrc) isLive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live > 0
}

func (s *liveSrc) pass(p []byte) PassSource {
	return func(use func([]byte) error) error {
		c := bytes.Clone(p)
		defer secmem.Wipe(c)
		return s.hand(func() error { return use(c) })
	}
}

func (s *liveSrc) lock(values map[string][]byte, lp, nlp []byte) LockSource {
	return func(use func(map[string][]byte, []byte, []byte) error) error {
		return s.hand(func() error { return use(values, bytes.Clone(lp), bytes.Clone(nlp)) })
	}
}

// watched wraps a backend and records every device call (a possible
// prompt) made while a copy of the passphrase is live.
type watched struct {
	hw.Backend
	src *liveSrc
	mu  sync.Mutex
	bad []string
}

func (w *watched) note(call string) {
	if w.src.isLive() {
		w.mu.Lock()
		w.bad = append(w.bad, call)
		w.mu.Unlock()
	}
}

func (w *watched) Enroll(id []byte) ([]byte, error) { w.note("Enroll"); return w.Backend.Enroll(id) }
func (w *watched) Secret(h []byte, p hw.Prompt) ([]byte, error) {
	w.note("Secret")
	return w.Backend.Secret(h, p)
}

// watchedAuth is watched for an hw.AuthBackend.
type watchedAuth struct{ *watched }

func (w watchedAuth) EnrollAuth(id, auth []byte) ([]byte, error) {
	w.note("EnrollAuth")
	return w.Backend.(hw.AuthBackend).EnrollAuth(id, auth)
}
func (w watchedAuth) SecretAuth(h, auth []byte, p hw.Prompt) ([]byte, error) {
	w.note("SecretAuth")
	return w.Backend.(hw.AuthBackend).SecretAuth(h, auth, p)
}

func watch(be hw.Backend, src *liveSrc) (hw.Backend, *watched) {
	w := &watched{Backend: be, src: src}
	if _, ok := be.(hw.AuthBackend); ok {
		return watchedAuth{w}, w
	}
	return w, w
}

// Ruling r4f (N2): no copy of a passphrase is live during any device call
// (a platform prompt: Windows Hello, Secure Enclave; or a TPM call): the
// copy is taken for the key derivation only, after the prompt for a plain
// backend and before the device call for an auth backend.
func TestNoPassphraseCopyAcrossDeviceCall(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cur, nxt func() hw.Backend
	}{
		{"plain-to-auth", func() hw.Backend { return soft.NewFakeHardware() }, func() hw.Backend { return newAuthDouble() }},
		{"auth-to-plain", func() hw.Backend { return newAuthDouble() }, func() hw.Backend { return soft.NewFakeHardware() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &liveSrc{}
			be, w := watch(tc.cur(), src)
			e := newEnv(t, be)
			v, rk := e.create(t)
			rk.Wipe()
			if err := v.VerifyPassphraseFrom(src.pass(pass)); err != nil {
				t.Fatalf("verify: %v", err)
			}
			pc, err := v.PreparePassphraseFrom(src.pass([]byte("a new long passphrase 1")))
			if err != nil {
				t.Fatalf("prepare passphrase: %v", err)
			}
			pc.Discard()
			nbe, nw := watch(tc.nxt(), src)
			dc, err := v.PrepareDeviceFrom(src.pass(pass), nbe)
			if err != nil {
				t.Fatalf("prepare device: %v", err)
			}
			dc.Discard()
			if src.calls == 0 {
				t.Fatal("the source was never used")
			}
			for _, ww := range []*watched{w, nw} {
				if len(ww.bad) > 0 {
					t.Errorf("device calls while a passphrase copy was live: %v", ww.bad)
				}
			}
		})
	}
}

// N1: a request secret's copy is never live while the vault call waits
// for v.mu (another operation's Save holds it across its file I/O, maybe
// without bound): it is taken only once the call holds what it needs.
func TestNoSecretCopyWhileWaitingForVaultLock(t *testing.T) {
	src := &liveSrc{}
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	rk.Wipe()
	it := putLockedCard(t, v, "card")
	calls := []struct {
		name string
		run  func() error
	}{
		{"verify", func() error { return v.VerifyPassphraseFrom(src.pass(pass)) }},
		{"passphrase", func() error {
			pc, err := v.PreparePassphraseFrom(src.pass([]byte("a new long passphrase 1")))
			pc.Discard()
			return err
		}},
		{"device", func() error {
			dc, err := v.PrepareDeviceFrom(src.pass(pass), newAuthDouble())
			dc.Discard()
			return err
		}},
		{"put", func() error {
			c, err := v.PreparePutFrom(Item{Name: "n", Type: TypeCard, Fields: cardFields(LevelSecret)}, src.lock(cardValues(), nil, nil), testLockKDF)
			c.Discard()
			return err
		}},
		{"lock-change", func() error {
			c, err := v.PrepareLockChangeFrom(it.ID, it.Version, src.lock(nil, lockPw, lockPw2), testLockKDF)
			c.Discard()
			return err
		}},
		{"lock-remove", func() error {
			c, err := v.PrepareLockRemoveFrom(it.ID, it.Version, src.lock(nil, lockPw, nil))
			c.Discard()
			return err
		}},
		{"reveal", func() error {
			val, err := v.RevealLockedFrom(it.ID, it.Version, "pin", src.pass(lockPw))
			secmem.Wipe(val)
			return err
		}},
	}
	for _, c := range calls {
		t.Run(c.name, func(t *testing.T) {
			v.mu.Lock() // a Save stuck in its I/O
			done := make(chan error, 1)
			go func() { done <- c.run() }()
			time.Sleep(150 * time.Millisecond)
			live := src.isLive()
			v.mu.Unlock()
			if err := <-done; err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if live {
				t.Fatalf("%s: a copy of the secret was live while waiting for the vault lock", c.name)
			}
		})
	}
	set := putSecretCard(t, v, "plain")
	t.Run("lock-set", func(t *testing.T) {
		v.mu.Lock()
		done := make(chan error, 1)
		go func() {
			c, err := v.PrepareLockSetFrom(set.ID, set.Version, []string{"pin"}, src.lock(nil, nil, lockPw), testLockKDF)
			c.Discard()
			done <- err
		}()
		time.Sleep(150 * time.Millisecond)
		live := src.isLive()
		v.mu.Unlock()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if live {
			t.Fatal("lock-set: a copy of the secret was live while waiting for the vault lock")
		}
	})
}

func putSecretCard(t *testing.T, v *Vault, name string) Item {
	t.Helper()
	if err := v.Put(Item{Name: name, Type: TypeCard, Fields: cardFields(LevelSecret)}, cardValues()); err != nil {
		t.Fatal(err)
	}
	return mustGet(t, v, name)
}

// A prepared change a lock wipes (WipeChange) holds no secret any more,
// and cannot be applied.
func TestWipeChangeZeroesAndRefuses(t *testing.T) {
	e := newEnv(t, soft.NewFakeHardware())
	v, rk := e.create(t)
	rk.Wipe()
	vals := cardValues()
	c, err := v.PreparePut(Item{Name: "n", Type: TypeCard, Fields: cardFields(LevelLocked)}, vals, nil, lockPw, testLockKDF)
	if err != nil {
		t.Fatal(err)
	}
	var held [][]byte
	for _, p := range c.pending {
		held = append(held, p.val)
	}
	for _, f := range c.rec.Fields {
		held = append(held, f.Value, f.Sealed)
	}
	if c.rec.Lock != nil {
		held = append(held, c.rec.Lock.Blob)
	}
	v.WipeChange(c)
	for i, b := range held {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("held buffer %d not zeroed: %s", i, fmt.Sprintf("%d bytes", len(b)))
		}
	}
	if !v.ChangeWiped(c) {
		t.Error("Wiped() is false after WipeChange")
	}
	if err := v.ApplyChange(c); err == nil {
		t.Fatal("a wiped change was applied")
	}
}
