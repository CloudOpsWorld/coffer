package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
)

// gitItem puts the locked login "gitlab" with app-unlock on.
func (o *oneUse) gitItem(t *testing.T) ItemMeta {
	t.Helper()
	m := o.lockedLogin(t)
	if err := o.c.SetAppUnlock(m.ID, true); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAppUnlockGit(t *testing.T) {
	o := newOneUse(t)
	m := o.gitItem(t)
	mark := len(o.events(t))
	type got struct {
		v   []byte
		err error
	}
	res := make(chan got, 1)
	git := o.client(t)
	go func() {
		v, err := git.RevealForGit(m.ID)
		res <- got{v, err}
	}()
	req := o.next(t, "unlock-request")
	if req.Item != m.ID || req.Channel != "git" || req.Field != "password" || req.Forwarded || req.Host != "" {
		t.Fatalf("unlock-request %+v", req)
	}
	if err := o.answer.UnlockOnce(req.ID, lockPW); err != nil {
		t.Fatalf("UnlockOnce: %v", err)
	}
	var g got
	select {
	case g = <-res:
	case <-time.After(prompt):
		t.Fatal("RevealForGit did not end")
	}
	if g.err != nil || string(g.v) != string(lockVal) {
		t.Fatalf("RevealForGit = %q, %v", g.v, g.err)
	}
	evs := o.events(t)[mark:]
	for _, d := range []string{"app-unlock-requested", "allow"} {
		es := decisions(evs, m.ID, d)
		if len(es) != 1 || es[0].Action != audit.ActionGitCredential || !strings.Contains(es[0].Method, "app-unlock-once") {
			t.Fatalf("%s entries: %+v\nall: %+v", d, es, evs)
		}
	}
	// Once: the next request is held again.
	go func() {
		v, err := git.RevealForGit(m.ID)
		res <- got{v, err}
	}()
	again := o.next(t, "unlock-request")
	if again.ID == req.ID {
		t.Fatal("the second request reused the first one's id")
	}
	if err := o.answer.UnlockCancel(again.ID); err != nil {
		t.Fatal(err)
	}
	if g := <-res; !errors.Is(g.err, ErrItemLocked) || g.v != nil {
		t.Fatalf("cancelled RevealForGit = %q, %v", g.v, g.err)
	}
}

func TestAppUnlockGitNoApp(t *testing.T) {
	o := newOneUse(t)
	m := o.gitItem(t)
	o.app.Close() // the app leaves (both attached connections): nothing can answer
	o.answer.Close()
	deadline := time.Now().Add(prompt)
	for o.srv.AppUnlockReady() {
		if time.Now().After(deadline) {
			t.Fatal("the app is still attached")
		}
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	v, err := o.client(t).RevealForGit(m.ID)
	if !errors.Is(err, ErrItemLocked) || v != nil {
		t.Fatalf("RevealForGit = %q, %v", v, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("refused after %v: it waited", time.Since(start))
	}
}
