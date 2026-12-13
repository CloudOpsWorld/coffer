package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"coffer/internal/audit"
	"coffer/internal/policy"
	"coffer/internal/sshagent"
	"coffer/internal/vault"
)

// putLockedLogin stores a login "gh" (plain url) whose password is locked.
func (le *lockEnv) putLockedLogin(t *testing.T) ItemMeta {
	t.Helper()
	m, err := le.c.Put(PutArgs{Name: "gh", Type: "login", Fields: []FieldSpec{
		fs("url", vault.KindURL, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelLocked)}},
		map[string][]byte{"url": []byte("https://github.com"), "password": lockVal}, nil, lockPW)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// putLockedKey stores an ssh-key "vaulted" whose private key is locked.
func (le *lockEnv) putLockedKey(t *testing.T) ItemMeta {
	t.Helper()
	priv, line, err := sshagent.Generate(sshagent.KindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	m, err := le.c.Put(PutArgs{Name: "vaulted", Type: "ssh-key", Fields: []FieldSpec{
		fs("private-key", vault.KindSSHPrivateKey, vault.LevelLocked), fs("public-key", vault.KindSSHPublicKey, vault.LevelPlain)}},
		map[string][]byte{"private-key": priv, "public-key": []byte(line)}, nil, lockPW)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGitLockedPasswordRefused(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.putLockedLogin(t)
	prompts, mark := p.count(), len(le.events(t))
	_, err := le.c.RevealForGit("gh")
	if !errors.Is(err, ErrItemLocked) || !strings.Contains(err.Error(), "the password is locked with an item lock; git cannot be given it") {
		t.Fatalf("RevealForGit = %v", err)
	}
	if p.count() != prompts {
		t.Fatal("refusal prompted")
	}
	evs := le.since(t, mark)
	if len(evs) != 1 || evs[0].Kind != audit.KindDenied || evs[0].ItemID != m.ID || evs[0].Decision != "item-locked" ||
		evs[0].Action != audit.ActionGitCredential || evs[0].Field != "password" {
		t.Fatalf("refusal entries: %+v", evs)
	}
	// A lock part with the git purpose is a bad request, and the password
	// is not echoed.
	_, _, err = le.c.releaseField("reveal-field", "gh", "", lockPW, purposeGit)
	if !errors.Is(err, ErrBadRequest) || strings.Contains(err.Error(), string(lockPW)) {
		t.Fatalf("lock part with git purpose = %v", err)
	}
	// Only the git purpose is known; a field with it is refused too.
	if _, _, err := le.c.releaseField("reveal-field", "gh", "password", nil, purposeGit); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("field with git purpose = %v", err)
	}
	if _, _, err := le.c.releaseField("reveal-field", "gh", "", nil, "other"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unknown purpose = %v", err)
	}
	// The ordinary reveal with the lock password still works.
	if v, _, err := le.c.RevealField("gh", "password", lockPW); err != nil || string(v) != string(lockVal) {
		t.Fatalf("reveal with lock password: %q, %v", v, err)
	}
}

func TestGitAllowedReleaseAudited(t *testing.T) {
	p := &countingPresence{}
	e, c := unlockedEnv(t, p)
	n := p.count()
	got, err := c.RevealForGit("github")
	if err != nil || string(got) != "hunter2" {
		t.Fatalf("RevealForGit = %q, %v", got, err)
	}
	if p.count() != n+1 {
		t.Fatalf("%d prompts, want 1", p.count()-n)
	}
	ev, _ := lastOfKind(e.events(t), audit.KindReveal)
	if ev.Decision != "allow" || ev.Action != audit.ActionGitCredential || ev.Field != "password" || ev.Item != "github" {
		t.Fatalf("release entry: %+v", ev)
	}
	// An item git does not use is refused before the prompt.
	if _, err := c.Put(PutArgs{Name: "note", Type: "secure-note", Fields: []FieldSpec{fs("body", vault.KindMultiline, vault.LevelSecret)}}, map[string][]byte{"body": []byte("b")}, nil, nil); err != nil {
		t.Fatal(err)
	}
	n = p.count()
	if _, err := c.RevealForGit("note"); !errors.Is(err, ErrNotFound) || p.count() != n {
		t.Fatalf("git on a note: %v, %d prompts", err, p.count()-n)
	}
}

// The UseSSHKey backstop: a locked private key is refused with ErrItemLocked
// before any prompt, even if the SSH agent layer let it through.
func TestUseSSHKeyRefusesLockedPrivateKey(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.putLockedKey(t)
	prompts, mark := p.count(), len(le.events(t))
	called := false
	err := le.srv.UseSSHKey(context.Background(), m.ID, "SHA256:x", policy.Requester{PID: 1, Exe: "/bin/x"}, localBind, func([]byte) (string, error) { called = true; return "", nil })
	if !errors.Is(err, ErrItemLocked) || called || p.count() != prompts {
		t.Fatalf("UseSSHKey = %v (called %v, %d prompts)", err, called, p.count()-prompts)
	}
	evs := le.since(t, mark)
	if len(evs) != 1 || evs[0].ItemID != m.ID || evs[0].Decision != "item-locked" || evs[0].Action != audit.ActionSSHSign {
		t.Fatalf("entries: %+v", evs)
	}
}

func TestStatusAndShowSayUnavailable(t *testing.T) {
	le := newLockEnv(t, &countingPresence{})
	le.putLockedLogin(t)
	le.putLockedKey(t)
	st, err := le.c.Status()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.SSHUnavailable) != 1 || st.SSHUnavailable[0] != "vaulted: private key is locked" ||
		len(st.GitUnavailable) != 1 || st.GitUnavailable[0] != "gh: password is locked" {
		t.Fatalf("status: ssh %v git %v", st.SSHUnavailable, st.GitUnavailable)
	}
	if m := mustShow(t, le.c, "vaulted"); len(m.Unavailable) != 1 || m.Unavailable[0] != "ssh: private key is locked" {
		t.Fatalf("show vaulted: %v", m.Unavailable)
	}
	if m := mustShow(t, le.c, "gh"); len(m.Unavailable) != 1 || m.Unavailable[0] != "git: password is locked" {
		t.Fatalf("show gh: %v", m.Unavailable)
	}
	if m := mustShow(t, le.c, "github"); len(m.Unavailable) != 0 {
		t.Fatalf("show github: %v", m.Unavailable)
	}
}
