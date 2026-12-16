package agent

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/policy"
	"coffer/internal/sshagent"
	"coffer/internal/vault"
)

// sshReq is the program behind a held SSH signature.
var sshReq = policy.Requester{PID: 4242, Exe: `C:\fake\ssh.exe`, Chain: []string{`C:\fake\git.exe`}}

// shortHold shortens the hold for the length of a test.
func shortHold(t *testing.T, d time.Duration) {
	t.Helper()
	old := appUnlockWait
	appUnlockWait = d
	t.Cleanup(func() { appUnlockWait = old })
}

// oneUse is an unlocked agent with an attached app, an ssh-key "vaulted"
// whose locked private key has app-unlock on, and a verified connection
// (answer) to answer with.
type oneUse struct {
	*lockEnv
	sw     *appSwitch
	p      *promptLog
	app    *Client // the attached poller
	answer *Client // the app's request connection
	after  uint64
	key    ItemMeta
	signed atomic.Int32
}

func newOneUse(t *testing.T) *oneUse {
	t.Helper()
	shortUIWait(t, 200*time.Millisecond)
	o := &oneUse{sw: &appSwitch{}, p: &promptLog{}}
	o.lockEnv = newLockEnv(t, o.p, withApp(o.sw))
	o.key = o.keyItem(t, "vaulted", true)
	o.app, o.answer = o.appClient(t, o.sw), o.appClient(t, o.sw)
	r, err := o.app.UIEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	o.after = r.Seq
	return o
}

// keyItem puts an ssh-key name whose private key is locked under lockPW,
// with app-unlock as on says.
func (o *oneUse) keyItem(t *testing.T, name string, on bool) ItemMeta {
	t.Helper()
	priv, line, err := sshagent.Generate(sshagent.KindEd25519)
	if err != nil {
		t.Fatal(err)
	}
	m, err := o.c.Put(PutArgs{Name: name, Type: "ssh-key", Fields: []FieldSpec{
		fs("private-key", vault.KindSSHPrivateKey, vault.LevelLocked), fs("public-key", vault.KindSSHPublicKey, vault.LevelPlain)}},
		map[string][]byte{"private-key": priv, "public-key": []byte(line)}, nil, lockPW)
	if err != nil {
		t.Fatal(err)
	}
	if on {
		if err := o.c.SetAppUnlock(m.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	return mustShow(t, o.c, m.ID)
}

// sign asks for a signature with item id as the SSH agent would.
func (o *oneUse) sign(ctx context.Context, id string) <-chan error {
	res := make(chan error, 1)
	go func() {
		res <- o.srv.UseSSHKey(ctx, id, "SHA256:k", sshReq, localBind, func(secret []byte) (string, error) {
			if !strings.Contains(string(secret), "PRIVATE KEY") {
				return "bad-key", errors.New("not a private key")
			}
			o.signed.Add(1)
			return "", nil
		})
	}()
	return res
}

// next returns the app's next unlock event of kind.
func (o *oneUse) next(t *testing.T, kind string) UnlockRequest {
	t.Helper()
	for deadline := time.Now().Add(prompt); time.Now().Before(deadline); {
		r, err := o.app.UIEvents(o.after)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range r.Events {
			o.after = e.Seq
			if e.Kind == kind && e.Unlock != nil {
				return *e.Unlock
			}
		}
		o.after = r.Seq
	}
	t.Fatalf("no %s event", kind)
	return UnlockRequest{}
}

// noUnlockEvent checks that no unlock event comes within one short poll.
func (o *oneUse) noUnlockEvent(t *testing.T) {
	t.Helper()
	r, err := o.app.UIEvents(o.after)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range r.Events {
		if e.Unlock != nil {
			t.Fatalf("unexpected unlock event %+v", e)
		}
	}
	o.after = r.Seq
}

func result(t *testing.T, res <-chan error) error {
	t.Helper()
	select {
	case err := <-res:
		return err
	case <-time.After(prompt):
		t.Fatal("the signature request did not end")
		return nil
	}
}

// decisions returns the entries since mark for item id with decision d.
func decisions(evs []audit.Event, id, d string) []audit.Event {
	var out []audit.Event
	for _, e := range evs {
		if e.ItemID == id && e.Decision == d {
			out = append(out, e)
		}
	}
	return out
}

func TestAppUnlockSigns(t *testing.T) {
	o := newOneUse(t)
	n, mark := o.p.count(), len(o.events(t))
	res := o.sign(context.Background(), o.key.ID)
	req := o.next(t, "unlock-request")
	if req.Item != o.key.ID || req.Field != "private-key" || req.Channel != "ssh" || req.Host != localBind.HostKey ||
		len(req.Chain) != 2 || req.Chain[0] != sshReq.Exe || len(req.ID) != 32 || req.SecondsLeft < 1 {
		t.Fatalf("unlock-request %+v", req)
	}
	if err := o.answer.UnlockOnce(req.ID, lockPW); err != nil {
		t.Fatalf("UnlockOnce: %v", err)
	}
	if err := result(t, res); err != nil || o.signed.Load() != 1 {
		t.Fatalf("sign: %v (signed %d)", err, o.signed.Load())
	}
	if o.p.count() != n+1 || !strings.Contains(o.p.last().Requester, "ssh.exe") {
		t.Fatalf("prompts %d, last %+v", o.p.count()-n, o.p.last())
	}
	if end := o.next(t, "unlock-ended"); end.ID != req.ID {
		t.Fatalf("unlock-ended %+v", end)
	}
	evs := o.events(t)[mark:]
	for _, d := range []string{"app-unlock-requested", "presence-approved", "allow"} {
		es := decisions(evs, o.key.ID, d)
		if len(es) != 1 || es[0].Action != audit.ActionSSHSign || !strings.Contains(es[0].Method, "app-unlock-once") {
			t.Fatalf("%s entries: %+v\nall: %+v", d, es, evs)
		}
	}
}

func TestAppUnlockSecondSignNeedsNewUnlock(t *testing.T) {
	o := newOneUse(t)
	res := o.sign(context.Background(), o.key.ID)
	first := o.next(t, "unlock-request")
	if err := o.answer.UnlockOnce(first.ID, lockPW); err != nil {
		t.Fatal(err)
	}
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
	shortHold(t, 300*time.Millisecond)
	n := o.p.count()
	res = o.sign(context.Background(), o.key.ID)
	if again := o.next(t, "unlock-request"); again.ID == first.ID {
		t.Fatal("the second request reused the first id")
	}
	if err := result(t, res); !errors.Is(err, ErrItemLocked) || o.p.count() != n || o.signed.Load() != 1 {
		t.Fatalf("second sign without an answer: %v (prompts %d, signed %d)", err, o.p.count()-n, o.signed.Load())
	}
}

func TestAppUnlockNoApp(t *testing.T) {
	o := newOneUse(t)
	off := o.keyItem(t, "plainlocked", false)
	n := o.p.count()
	if err := result(t, o.sign(context.Background(), off.ID)); !errors.Is(err, ErrItemLocked) || o.p.count() != n {
		t.Fatalf("app-unlock off: %v", err)
	}
	o.noUnlockEvent(t)
	o.app.Close()
	o.answer.Close()
	waitFor(t, "detach", func() bool { return !o.srv.appAttached() })
	start := time.Now()
	if err := result(t, o.sign(context.Background(), o.key.ID)); !errors.Is(err, ErrItemLocked) || o.p.count() != n {
		t.Fatalf("no app: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("no app attached, yet the request was held")
	}
}

func TestAppUnlockTimeout(t *testing.T) {
	shortHold(t, 300*time.Millisecond)
	o := newOneUse(t)
	mark := len(o.events(t))
	res := o.sign(context.Background(), o.key.ID)
	req := o.next(t, "unlock-request")
	if err := result(t, res); !errors.Is(err, ErrItemLocked) {
		t.Fatalf("timeout: %v", err)
	}
	if end := o.next(t, "unlock-ended"); end.ID != req.ID {
		t.Fatalf("ended %+v", end)
	}
	if es := decisions(o.events(t)[mark:], o.key.ID, "timeout"); len(es) != 1 || es[0].Kind != audit.KindDenied {
		t.Fatalf("timeout entry: %+v", es)
	}
	if err := o.answer.UnlockOnce(req.ID, lockPW); !errors.Is(err, ErrNotFound) {
		t.Fatalf("late answer: %v", err)
	}
}

func TestAppUnlockCancel(t *testing.T) {
	o := newOneUse(t)
	n, mark := o.p.count(), len(o.events(t))
	res := o.sign(context.Background(), o.key.ID)
	req := o.next(t, "unlock-request")
	if err := o.answer.UnlockCancel(req.ID); err != nil {
		t.Fatalf("UnlockCancel: %v", err)
	}
	if err := result(t, res); !errors.Is(err, ErrItemLocked) || o.p.count() != n {
		t.Fatalf("cancelled: %v", err)
	}
	if es := decisions(o.events(t)[mark:], o.key.ID, "cancelled"); len(es) != 1 {
		t.Fatalf("cancel entry: %+v", es)
	}
}

func TestAppUnlockWrongPassword(t *testing.T) {
	o := newOneUse(t)
	mark := len(o.events(t))
	res := o.sign(context.Background(), o.key.ID)
	req := o.next(t, "unlock-request")
	if err := o.answer.UnlockOnce(req.ID, lockPW2); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := result(t, res); !errors.Is(err, ErrItemLocked) || o.signed.Load() != 0 {
		t.Fatalf("sign after a wrong password: %v", err)
	}
	o.next(t, "unlock-ended")
	failed := false
	for _, e := range o.events(t)[mark:] {
		failed = failed || e.Action == audit.ActionLockFailed && e.ItemID == o.key.ID
	}
	if !failed || o.fails(o.key.ID) != 1 {
		t.Fatalf("lock-failed not recorded (fails %d)", o.fails(o.key.ID))
	}
	if err := result(t, o.sign(context.Background(), o.key.ID)); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("in backoff: %v", err)
	}
	o.noUnlockEvent(t)
}

func TestAppUnlockAnswerFromNonApp(t *testing.T) {
	o := newOneUse(t)
	other := o.client(t) // not the app
	n := o.p.count()
	res := o.sign(context.Background(), o.key.ID)
	req := o.next(t, "unlock-request")
	if err := other.UnlockOnce(req.ID, lockPW); !errors.Is(err, ErrDenied) || o.p.count() != n {
		t.Fatalf("answer from another program: %v", err)
	}
	if err := o.answer.UnlockOnce(req.ID, lockPW); err != nil {
		t.Fatalf("the app's answer after it: %v", err)
	}
	if err := result(t, res); err != nil {
		t.Fatal(err)
	}
}

func TestAppUnlockFirstAnswerWins(t *testing.T) {
	o := newOneUse(t)
	n := o.p.count()
	res := o.sign(context.Background(), o.key.ID)
	req := o.next(t, "unlock-request")
	if err := o.answer.UnlockOnce(req.ID, lockPW); err != nil {
		t.Fatal(err)
	}
	if err := o.answer.UnlockOnce(req.ID, lockPW); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second answer: %v", err)
	}
	if err := result(t, res); err != nil || o.p.count() != n+1 {
		t.Fatalf("sign %v, prompts %d", err, o.p.count()-n)
	}
}

func TestAppUnlockClientGone(t *testing.T) {
	o := newOneUse(t)
	n := o.p.count()
	ctx, cancel := context.WithCancel(context.Background())
	res := o.sign(ctx, o.key.ID)
	req := o.next(t, "unlock-request")
	cancel()
	if err := result(t, res); err == nil {
		t.Fatal("signed for a client that went away")
	}
	if end := o.next(t, "unlock-ended"); end.ID != req.ID {
		t.Fatalf("ended %+v", end)
	}
	if err := o.answer.UnlockOnce(req.ID, lockPW); !errors.Is(err, ErrNotFound) || o.p.count() != n {
		t.Fatalf("late answer: %v", err)
	}
}

func TestAppUnlockLockDuringHold(t *testing.T) {
	o := newOneUse(t)
	n := o.p.count()
	res := o.sign(context.Background(), o.key.ID)
	req := o.next(t, "unlock-request")
	if err := o.c.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := result(t, res); !errors.Is(err, ErrLocked) {
		t.Fatalf("lock during the hold: %v", err)
	}
	if end := o.next(t, "unlock-ended"); end.ID != req.ID {
		t.Fatalf("ended %+v", end)
	}
	if o.p.count() != n || o.signed.Load() != 0 {
		t.Fatal("prompted or signed after a lock")
	}
}

// An edit of the held item ends the hold at once (the dialog closes), the
// client is refused with no prompt, and a late answer finds nothing.
func TestAppUnlockItemEditedDuringHold(t *testing.T) {
	for _, edit := range []string{"rename", "app-unlock-off"} {
		o := newOneUse(t)
		res := o.sign(context.Background(), o.key.ID)
		req := o.next(t, "unlock-request")
		n := o.p.count()
		var err error
		if edit == "rename" {
			_, err = o.c.Put(PutArgs{ID: o.key.ID, Name: "renamed"}, nil, nil, nil)
		} else {
			err = o.c.SetAppUnlock(o.key.ID, false)
		}
		if err != nil {
			t.Fatal(err)
		}
		n = o.p.count() // the edit's own prompt
		if end := o.next(t, "unlock-ended"); end.ID != req.ID {
			t.Fatalf("%s: unlock-ended %+v", edit, end)
		}
		if err := result(t, res); !errors.Is(err, ErrItemLocked) || o.signed.Load() != 0 {
			t.Fatalf("%s: sign after an edit: %v (signed %d)", edit, err, o.signed.Load())
		}
		if err := o.answer.UnlockOnce(req.ID, lockPW); !errors.Is(err, ErrNotFound) || o.p.count() != n {
			t.Fatalf("%s: late answer: %v (prompts %d)", edit, err, o.p.count()-n)
		}
	}
}

func TestAppUnlockHoldCap(t *testing.T) {
	o := newOneUse(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := o.sign(ctx, o.key.ID)
	o.next(t, "unlock-request")
	if err := result(t, o.sign(context.Background(), o.key.ID)); !errors.Is(err, ErrItemLocked) {
		t.Fatalf("second hold for one item: %v", err)
	}
	old := maxHolds
	maxHolds = 1
	t.Cleanup(func() { maxHolds = old })
	other := o.keyItem(t, "other", true)
	if err := result(t, o.sign(context.Background(), other.ID)); !errors.Is(err, ErrItemLocked) {
		t.Fatalf("over the cap: %v", err)
	}
	o.noUnlockEvent(t)
	cancel()
	result(t, res)
}
