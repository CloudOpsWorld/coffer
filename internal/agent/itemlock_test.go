package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/vault"
)

// Test lock passwords and the locked value. None is a substring of a fixed
// error text, so the no-echo checks cannot match by accident.
var (
	lockPW   = []byte("orchid-tandem-42!")
	lockPW2  = []byte("basalt-meadow-77?")
	wrongPW  = []byte("quartz-lantern-9#")
	shortPW  = []byte("tiny-pw-3")
	lockVal  = []byte("9731LOCKMARK")
	lockVal2 = []byte("5520NEWMARK")
)

// testLockKDF keeps item-lock derivations cheap in tests.
var testLockKDF = vault.LockKDF{Memory: 8192, Time: 1, Threads: 1}

// lockHarness is the injected lock clock and derivation hook.
type lockHarness struct {
	mu                sync.Mutex
	now               time.Time
	hook              func()
	after             func() // runs once a derivation has returned
	derives           int
	active, maxActive int
}

func (h *lockHarness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *lockHarness) advance(d time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(d)
	h.mu.Unlock()
}

func (h *lockHarness) setHook(f func()) {
	h.mu.Lock()
	h.hook = f
	h.mu.Unlock()
}

func (h *lockHarness) setAfter(f func()) {
	h.mu.Lock()
	h.after = f
	h.mu.Unlock()
}

// afterDerive is Server.lockAfterDeriveHook.
func (h *lockHarness) afterDerive() {
	h.mu.Lock()
	f := h.after
	h.mu.Unlock()
	if f != nil {
		f()
	}
}

func (h *lockHarness) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.derives
}

// onDerive is Server.lockDeriveHook: it counts derivations and how many
// run at once, and runs the test's hook.
func (h *lockHarness) onDerive() {
	h.mu.Lock()
	h.derives++
	h.active++
	h.maxActive = max(h.maxActive, h.active)
	f := h.hook
	h.mu.Unlock()
	if f != nil {
		f()
	}
	time.Sleep(20 * time.Millisecond) // widen the window a second derivation would overlap
	h.mu.Lock()
	h.active--
	h.mu.Unlock()
}

// lockEnv is an unlocked env with cheap item locks, the lock clock and the
// derivation hook of h, and every response's Err collected in errs.
type lockEnv struct {
	*env
	c    *Client
	h    *lockHarness
	mu   sync.Mutex
	errs []string
}

func newLockEnv(t *testing.T, p hw.Presence, opts ...func(*Server)) *lockEnv {
	t.Helper()
	le := &lockEnv{h: &lockHarness{now: time.Unix(1_800_000_000, 0)}}
	le.env = newEnv(t, p, 0, append([]func(*Server){func(s *Server) {
		s.LockKDF = testLockKDF
		s.lockNow = le.h.clock
		s.lockDeriveHook = le.h.onDerive
		s.lockAfterDeriveHook = le.h.afterDerive
		s.afterResponse = func(r Response) {
			le.mu.Lock()
			le.errs = append(le.errs, r.Err)
			le.mu.Unlock()
		}
	}}, opts...)...)
	le.c = le.client(t)
	if _, err := le.c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	return le
}

// lockedItem creates "safe": a custom item with a plain note and a locked
// pin (lockVal under lockPW).
func (le *lockEnv) lockedItem(t *testing.T) ItemMeta {
	t.Helper()
	m, err := le.c.Put(PutArgs{Name: "safe", Type: "custom", Fields: []FieldSpec{
		fs("note", vault.KindText, vault.LevelPlain), fs("pin", vault.KindPassword, vault.LevelLocked)}},
		map[string][]byte{"note": []byte("hello"), "pin": lockVal}, nil, lockPW)
	if err != nil {
		t.Fatalf("put locked item: %v", err)
	}
	if !m.Locked {
		t.Fatalf("not locked: %+v", m)
	}
	return m
}

// since returns the audit entries after the first mark ones.
func (le *lockEnv) since(t *testing.T, mark int) []audit.Event {
	t.Helper()
	return le.events(t)[mark:]
}

func (le *lockEnv) fails(id string) int {
	le.srv.mu.Lock()
	defer le.srv.mu.Unlock()
	if lf := le.srv.lockFails[id]; lf != nil {
		return lf.n
	}
	return 0
}

// want checks that evs are exactly the (kind, action, decision) triples.
func wantEntries(t *testing.T, evs []audit.Event, want ...[3]string) {
	t.Helper()
	if len(evs) != len(want) {
		t.Fatalf("%d entries, want %d: %+v", len(evs), len(want), evs)
	}
	for i, w := range want {
		e := evs[i]
		if e.Kind != w[0] || e.Action != w[1] || e.Decision != w[2] {
			t.Fatalf("entry %d: %s/%s/%s, want %v (%+v)", i, e.Kind, e.Action, e.Decision, w, e)
		}
	}
}

// Spec §5 Q5: presence first, then the lock password. A denied prompt
// costs no derivation; an approved prompt with a wrong password writes the
// approval and a lock-failed entry; the right one releases the value.
func TestLockedRevealOrderPresenceThenPassword(t *testing.T) {
	p := &switchPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)

	p.set(true)
	d, mark := le.h.count(), len(le.events(t))
	if v, _, err := le.c.RevealField("safe", "pin", wrongPW); !errors.Is(err, ErrDenied) || v != nil {
		t.Fatalf("denied presence: %q %v", v, err)
	}
	if le.h.count() != d {
		t.Fatal("derived after a denied prompt")
	}
	evs := le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindDenied, audit.ActionReveal, "denied"})
	if evs[0].Field != "pin" || evs[0].ItemID != m.ID {
		t.Fatalf("denied entry: %+v", evs[0])
	}

	p.set(false)
	mark = len(le.events(t))
	if v, _, err := le.c.RevealField("safe", "pin", wrongPW); !errors.Is(err, ErrWrongLockPassword) || v != nil {
		t.Fatalf("wrong lock password: %q %v", v, err)
	}
	evs = le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindReveal, audit.ActionReveal, "presence-approved"},
		[3]string{audit.KindDenied, audit.ActionLockFailed, "wrong-lock-password"})
	for _, e := range evs {
		if e.Field != "pin" || e.ItemID != m.ID {
			t.Fatalf("entry without field or item id: %+v", e)
		}
	}
	if !strings.Contains(evs[0].Method, "lock password next") {
		t.Fatalf("entry A method %q", evs[0].Method)
	}

	le.h.advance(time.Hour) // past the backoff
	mark = len(le.events(t))
	v, info, err := le.c.RevealField("safe", "pin", lockPW)
	if err != nil || !bytes.Equal(v, lockVal) || info.Field.Level != string(vault.LevelLocked) {
		t.Fatalf("right lock password: %q %+v %v", v, info, err)
	}
	evs = le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindReveal, audit.ActionReveal, "presence-approved"},
		[3]string{audit.KindReveal, audit.ActionReveal, "allow"})
	if evs[1].Method != "lock password ok" {
		t.Fatalf("entry B method %q", evs[1].Method)
	}
	p.mu.Lock()
	reason := p.prompts[len(p.prompts)-1].Reason
	p.mu.Unlock()
	if !strings.HasPrefix(reason, "LOCKED ") {
		t.Fatalf("prompt reason %q", reason)
	}
}

// No lock part (or an empty one): ErrLockPasswordRequired with no prompt
// and no derivation, on record (ruling c4: certain to fail, decidable
// without secrets) with the attempted action and the field.
func TestLockPasswordRequiredBeforePrompt(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	now := time.Now()
	le.srv.mu.Lock()
	le.srv.refusalClock = func() time.Time { now = now.Add(time.Hour); return now } // no rate limiting
	le.srv.mu.Unlock()
	n, d, mark := p.count(), le.h.count(), len(le.events(t))
	if _, _, err := le.c.RevealField("safe", "pin", nil); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("reveal: %v", err)
	}
	if _, _, err := le.c.CopyField("safe", "pin", nil); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("copy: %v", err)
	}
	if _, _, err := le.c.RevealField("safe", "pin", []byte{}); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("empty password: %v", err)
	}
	if p.count() != n || le.h.count() != d {
		t.Fatalf("prompts %d, derivations %d", p.count()-n, le.h.count()-d)
	}
	evs := le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindDenied, audit.ActionReveal, "lock-password-required"},
		[3]string{audit.KindDenied, audit.ActionCopy, "lock-password-required"},
		[3]string{audit.KindDenied, audit.ActionReveal, "lock-password-required"})
	for _, e := range evs {
		if e.Field != "pin" || e.ItemID != m.ID || e.Item != "safe" {
			t.Fatalf("refusal entry: %+v", e)
		}
	}
	// The plain field of a locked item needs nothing.
	if v, _, err := le.c.RevealField("safe", "note", nil); err != nil || string(v) != "hello" {
		t.Fatalf("plain field: %q %v", v, err)
	}
}

// Grace never applies: every locked use prompts and derives.
func TestLockedFieldEveryUsePrompts(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	le.lockedItem(t)
	n, d := p.count(), le.h.count()
	for i := 0; i < 2; i++ {
		if v, _, err := le.c.CopyField("safe", "pin", lockPW); err != nil || !bytes.Equal(v, lockVal) {
			t.Fatalf("use %d: %q %v", i, v, err)
		}
	}
	if p.count()-n != 2 || le.h.count()-d != 2 {
		t.Fatalf("prompts %d, derivations %d; want 2 and 2", p.count()-n, le.h.count()-d)
	}
}

func TestLockBackoff(t *testing.T) {
	for n, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second,
		10: 512 * time.Second, 11: 15 * time.Minute, 64: 15 * time.Minute, 1000: 15 * time.Minute} {
		if got := lockBackoff(n); got != want {
			t.Fatalf("lockBackoff(%d) = %v, want %v", n, got, want)
		}
	}
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	fail := func() {
		t.Helper()
		if _, _, err := le.c.RevealField("safe", "pin", wrongPW); !errors.Is(err, ErrWrongLockPassword) {
			t.Fatalf("wrong password: %v", err)
		}
	}
	mark := len(le.events(t))
	for _, wait := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second} {
		fail()
		n := p.count()
		le.h.advance(wait - 100*time.Millisecond)
		_, _, err := le.c.RevealField("safe", "pin", lockPW)
		if !errors.Is(err, ErrLockedOut) || !strings.Contains(err.Error(), "wait 1s") {
			t.Fatalf("inside the %v backoff: %v", wait, err)
		}
		if p.count() != n {
			t.Fatal("prompted during the backoff")
		}
		le.h.advance(200 * time.Millisecond)
	}
	var refusal audit.Event
	for _, e := range le.since(t, mark) {
		if e.Decision == "lock-backoff" {
			refusal = e
			break
		}
	}
	if refusal.Kind != audit.KindDenied || refusal.ItemID != m.ID || refusal.Field != "pin" || refusal.Action != audit.ActionReveal {
		t.Fatalf("backoff refusal entry: %+v", refusal)
	}

	// A success resets the count: one failure later, the wait is 1 s again.
	if _, _, err := le.c.RevealField("safe", "pin", lockPW); err != nil {
		t.Fatal(err)
	}
	if le.fails(m.ID) != 0 {
		t.Fatalf("count after success: %d", le.fails(m.ID))
	}
	fail()
	le.h.advance(1100 * time.Millisecond)
	if _, _, err := le.c.RevealField("safe", "pin", lockPW); err != nil {
		t.Fatalf("after a reset and one failure: %v", err)
	}

	// Ten failures in a row block the item, past any backoff.
	for i := 0; i < 10; i++ {
		fail()
		le.h.advance(16 * time.Minute)
	}
	n := p.count()
	_, _, err := le.c.RevealField("safe", "pin", lockPW)
	if !errors.Is(err, ErrLockedOut) || !strings.Contains(err.Error(), "blocked after 10 failed lock passwords") {
		t.Fatalf("blocked: %v", err)
	}
	if p.count() != n {
		t.Fatal("prompted while blocked")
	}
	if e, _ := lastOfKind(le.events(t), audit.KindDenied); e.Decision != "lock-blocked" || e.ItemID != m.ID {
		t.Fatalf("blocked refusal entry: %+v", e)
	}

	// Lock and unlock with the passphrase clears it.
	if err := le.c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := le.c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if v, _, err := le.c.RevealField("safe", "pin", lockPW); err != nil || !bytes.Equal(v, lockVal) {
		t.Fatalf("after lock and unlock: %q %v", v, err)
	}
}

// hookPresence approves, running f (if set) in every Confirm.
type hookPresence struct {
	mu sync.Mutex
	f  func()
	n  int
}

func (p *hookPresence) Confirm(context.Context, hw.Prompt) error {
	p.mu.Lock()
	p.n++
	f := p.f
	p.mu.Unlock()
	if f != nil {
		f()
	}
	return nil
}

// Two concurrent wrong guesses, both admitted before either failed: the
// derivations run one at a time, both count, and a third guess at once is
// backed off. (The hook moves the lock clock past each backoff, so the
// second guess passes the re-check made under lockKDFMu.)
func TestLockGuessesSerializedAndBackedOff(t *testing.T) {
	p := &hookPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	c2 := le.client(t)

	var admitted sync.WaitGroup
	admitted.Add(2)
	p.mu.Lock()
	p.f = func() { admitted.Done(); admitted.Wait() } // both pass the gate before either derives
	p.mu.Unlock()
	le.h.setHook(func() { le.h.advance(1500 * time.Millisecond) })

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, c := range []*Client{le.c, c2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, errs[i] = c.RevealField("safe", "pin", wrongPW)
		}()
	}
	wg.Wait()
	p.mu.Lock()
	p.f = nil
	p.mu.Unlock()
	for i, err := range errs {
		if !errors.Is(err, ErrWrongLockPassword) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	le.h.mu.Lock()
	maxActive := le.h.maxActive
	le.h.mu.Unlock()
	if maxActive != 1 {
		t.Fatalf("%d derivations at once", maxActive)
	}
	if n := le.fails(m.ID); n != 2 {
		t.Fatalf("failures counted: %d, want 2", n)
	}
	if _, _, err := le.c.RevealField("safe", "pin", lockPW); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("third guess at once: %v", err)
	}

	// With the clock standing still, the re-check under lockKDFMu refuses
	// the second of two admitted guesses after its prompt: one derivation,
	// one failure, and the refusal is on record after its approval.
	if err := le.c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := le.c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	le.h.setHook(nil)
	admitted.Add(2)
	p.mu.Lock()
	p.f = func() { admitted.Done(); admitted.Wait() }
	p.mu.Unlock()
	d, mark := le.h.count(), len(le.events(t))
	for i, c := range []*Client{le.c, c2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, errs[i] = c.RevealField("safe", "pin", wrongPW)
		}()
	}
	wg.Wait()
	p.mu.Lock()
	p.f = nil
	p.mu.Unlock()
	wrong, out := 0, 0
	for _, err := range errs {
		switch {
		case errors.Is(err, ErrWrongLockPassword):
			wrong++
		case errors.Is(err, ErrLockedOut):
			out++
		default:
			t.Fatalf("guess: %v", err)
		}
	}
	if wrong != 1 || out != 1 || le.fails(m.ID) != 1 {
		t.Fatalf("%d wrong, %d backed off, %d counted", wrong, out, le.fails(m.ID))
	}
	if le.h.count()-d != 2 { // the hook runs for both; only one gets past the re-check
		t.Fatalf("%d derivation sections", le.h.count()-d)
	}
	var approved, backoff int
	for _, e := range le.since(t, mark) {
		switch {
		case e.Decision == "presence-approved":
			approved++
		case e.Decision == "lock-backoff" && e.Kind == audit.KindDenied && e.ItemID == m.ID:
			backoff++
		}
	}
	if approved != 2 || backoff != 1 {
		t.Fatalf("%d approvals, %d backoff refusals after approval", approved, backoff)
	}
}

// The item changes (or the vault locks) while the lock password is being
// checked: nothing is released and no allow entry is written.
func TestLockedRevealConflictDuringKDF(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	c2 := le.client(t)

	var hookErr error
	le.h.setHook(func() {
		le.h.setHook(nil)
		_, hookErr = c2.Put(PutArgs{ID: m.ID, Tags: []string{"edited"}}, nil, nil, nil)
	})
	mark := len(le.events(t))
	v, _, err := le.c.RevealField("safe", "pin", lockPW)
	if hookErr != nil {
		t.Fatalf("edit during the derivation: %v", hookErr)
	}
	if !errors.Is(err, ErrConflict) || v != nil {
		t.Fatalf("edited meanwhile: %q %v", v, err)
	}
	for _, e := range le.since(t, mark) {
		if e.Decision == "allow" {
			t.Fatalf("allow entry: %+v", e)
		}
	}
	if le.fails(m.ID) != 0 {
		t.Fatal("a conflict counted as a failed lock password")
	}

	le.h.setHook(func() {
		le.h.setHook(nil)
		hookErr = c2.Lock()
	})
	mark = len(le.events(t))
	v, _, err = le.c.RevealField("safe", "pin", lockPW)
	if hookErr != nil {
		t.Fatal(hookErr)
	}
	if !errors.Is(err, ErrLocked) || v != nil {
		t.Fatalf("locked meanwhile: %q %v", v, err)
	}
	for _, e := range le.since(t, mark) {
		if e.Decision == "allow" {
			t.Fatalf("allow entry: %+v", e)
		}
	}
}

// Review I2: the item changes, or the vault locks, after RevealLocked has
// derived and opened the value: the post-derivation checks (epoch, item
// version) withhold it, with no allow entry and no failure counted.
func TestLockedRevealChangedAfterDerivation(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	c2 := le.client(t)

	var hookErr error
	le.h.setAfter(func() {
		le.h.setAfter(nil)
		_, hookErr = c2.Put(PutArgs{ID: m.ID, Tags: []string{"edited"}}, nil, nil, nil)
	})
	mark := len(le.events(t))
	v, _, err := le.c.RevealField("safe", "pin", lockPW)
	if hookErr != nil {
		t.Fatalf("edit after the derivation: %v", hookErr)
	}
	if !errors.Is(err, ErrConflict) || v != nil {
		t.Fatalf("edited after the derivation: %q %v", v, err)
	}
	for _, e := range le.since(t, mark) {
		if e.Decision == "allow" {
			t.Fatalf("allow entry: %+v", e)
		}
	}
	if le.fails(m.ID) != 0 {
		t.Fatal("a conflict counted as a failed lock password")
	}

	le.h.setAfter(func() {
		le.h.setAfter(nil)
		hookErr = c2.Lock()
	})
	mark = len(le.events(t))
	v, _, err = le.c.RevealField("safe", "pin", lockPW)
	if hookErr != nil {
		t.Fatal(hookErr)
	}
	if !errors.Is(err, ErrLocked) || v != nil {
		t.Fatalf("locked after the derivation: %q %v", v, err)
	}
	for _, e := range le.since(t, mark) {
		if e.Decision == "allow" {
			t.Fatalf("allow entry: %+v", e)
		}
	}
}

// Review I1: another client's put that lands while a lock-touching put
// waits for or runs its derivation is never undone: the lock-touching put
// fails with ErrConflict, the other edit stays, no failure is counted.
func TestLockedPutConflictKeepsOtherEdit(t *testing.T) {
	for _, when := range []string{"before", "after"} {
		t.Run(when, func(t *testing.T) {
			p := &countingPresence{}
			le := newLockEnv(t, p)
			m := le.lockedItem(t)
			c2 := le.client(t)
			var hookErr error
			edit := func() {
				_, hookErr = c2.Put(PutArgs{ID: m.ID, Tags: []string{"edited"}}, nil, nil, nil)
			}
			if when == "before" {
				le.h.setHook(func() { le.h.setHook(nil); edit() })
			} else {
				le.h.setAfter(func() { le.h.setAfter(nil); edit() })
			}
			_, err := le.c.Put(PutArgs{ID: m.ID}, map[string][]byte{"pin": lockVal2}, lockPW, nil)
			if hookErr != nil {
				t.Fatalf("other edit: %v", hookErr)
			}
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("lock-touching put: %v", err)
			}
			if got := mustShow(t, le.c, "safe"); !slices.Equal(got.Tags, []string{"edited"}) {
				t.Fatalf("the other edit was undone: tags %v", got.Tags)
			}
			if le.fails(m.ID) != 0 {
				t.Fatal("a conflict counted as a failed lock password")
			}
			if v, _, err := le.c.RevealField("safe", "pin", lockPW); err != nil || !bytes.Equal(v, lockVal) {
				t.Fatalf("locked value: %q %v", v, err)
			}
		})
	}
}

func TestItemLockOps(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	id := mustShow(t, le.c, "github").ID

	mark := len(le.events(t))
	if err := le.c.ItemLockSet("github", []string{"password"}, lockPW); err != nil {
		t.Fatalf("set: %v", err)
	}
	evs := le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindItemLock, audit.ActionLockSet, ""})
	if evs[0].ItemID != id || evs[0].Field != "password" {
		t.Fatalf("lock-set entry: %+v", evs[0])
	}
	m := mustShow(t, le.c, "github")
	if f, _ := m.Field("password"); !m.Locked || f.Level != string(vault.LevelLocked) {
		t.Fatalf("after set: %+v", m)
	}
	if v, _, err := le.c.RevealField("github", "password", lockPW); err != nil || string(v) != "hunter2" {
		t.Fatalf("reveal after set: %q %v", v, err)
	}

	// A wrong old password counts as a failure.
	mark = len(le.events(t))
	if err := le.c.ItemLockChange("github", wrongPW, lockPW2); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("change with a wrong password: %v", err)
	}
	wantEntries(t, le.since(t, mark), [3]string{audit.KindItemLock, audit.ActionLockChange, "presence-approved"},
		[3]string{audit.KindDenied, audit.ActionLockFailed, "wrong-lock-password"})
	if le.fails(id) != 1 {
		t.Fatalf("failures: %d", le.fails(id))
	}

	le.h.advance(time.Hour)
	mark = len(le.events(t))
	if err := le.c.ItemLockChange("github", lockPW, lockPW2); err != nil {
		t.Fatalf("change: %v", err)
	}
	wantEntries(t, le.since(t, mark), [3]string{audit.KindItemLock, audit.ActionLockChange, "presence-approved"},
		[3]string{audit.KindItemLock, audit.ActionLockChange, ""})
	if le.fails(id) != 0 {
		t.Fatal("a success did not reset the count")
	}
	if _, _, err := le.c.RevealField("github", "password", lockPW); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("old password after change: %v", err)
	}
	le.h.advance(time.Hour)
	if v, _, err := le.c.RevealField("github", "password", lockPW2); err != nil || string(v) != "hunter2" {
		t.Fatalf("new password after change: %q %v", v, err)
	}

	mark = len(le.events(t))
	if err := le.c.ItemLockRemove("github", lockPW2); err != nil {
		t.Fatalf("remove: %v", err)
	}
	wantEntries(t, le.since(t, mark), [3]string{audit.KindItemLock, audit.ActionLockRemove, "presence-approved"},
		[3]string{audit.KindItemLock, audit.ActionLockRemove, ""})
	m = mustShow(t, le.c, "github")
	if f, _ := m.Field("password"); m.Locked || f.Level != string(vault.LevelSecret) {
		t.Fatalf("after remove: %+v", m)
	}
	if v, _, err := le.c.RevealField("github", "password", nil); err != nil || string(v) != "hunter2" {
		t.Fatalf("reveal after remove: %q %v", v, err)
	}
}

// T3 c5: lock-set, change and remove are refused before the prompt (and
// audited with their action) when certain to fail.
func TestItemLockOpsRefusedBeforePrompt(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	le.lockedItem(t)
	now := time.Now()
	le.srv.mu.Lock()
	le.srv.refusalClock = func() time.Time { now = now.Add(time.Hour); return now } // no rate limiting
	le.srv.mu.Unlock()
	n, d := p.count(), le.h.count()
	cases := []struct {
		name   string
		do     func() error
		want   error
		action string
	}{
		{"set on a locked item", func() error { return le.c.ItemLockSet("safe", []string{"note"}, lockPW2) }, ErrBadRequest, audit.ActionLockSet},
		{"set of no such field", func() error { return le.c.ItemLockSet("github", []string{"nosuch"}, lockPW) }, ErrBadRequest, audit.ActionLockSet},
		{"set without a password", func() error { return le.c.ItemLockSet("github", []string{"password"}, nil) }, ErrLockPasswordRequired, audit.ActionLockSet},
		{"change without a lock", func() error { return le.c.ItemLockChange("github", lockPW, lockPW2) }, ErrBadRequest, audit.ActionLockChange},
		{"change without the old password", func() error { return le.c.ItemLockChange("safe", nil, lockPW2) }, ErrLockPasswordRequired, audit.ActionLockChange},
		{"remove without a lock", func() error { return le.c.ItemLockRemove("github", lockPW) }, ErrBadRequest, audit.ActionLockRemove},
		{"remove without the password", func() error { return le.c.ItemLockRemove("safe", nil) }, ErrLockPasswordRequired, audit.ActionLockRemove},
		{"no such item", func() error { return le.c.ItemLockRemove("nosuch", lockPW) }, ErrNotFound, audit.ActionLockRemove},
	}
	for _, tc := range cases {
		if err := tc.do(); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
		e, _ := lastOfKind(le.events(t), audit.KindDenied)
		if e.Action != tc.action {
			t.Fatalf("%s: refusal entry %+v", tc.name, e)
		}
	}
	if p.count() != n || le.h.count() != d {
		t.Fatalf("prompts %d, derivations %d", p.count()-n, le.h.count()-d)
	}
}

func TestPutTouchingLockedFieldNeedsPassword(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	d := le.h.count()
	// A plain edit of a locked item needs no lock password.
	if _, err := le.c.Put(PutArgs{ID: m.ID}, map[string][]byte{"note": []byte("bye")}, nil, nil); err != nil {
		t.Fatalf("plain edit: %v", err)
	}
	if le.h.count() != d {
		t.Fatal("a plain edit derived a lock key")
	}
	// A new locked value without the password: refused before the prompt.
	n := p.count()
	if _, err := le.c.Put(PutArgs{ID: m.ID}, map[string][]byte{"pin": lockVal2}, nil, nil); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("no password: %v", err)
	}
	if p.count() != n {
		t.Fatal("prompted")
	}
	if e, _ := lastOfKind(le.events(t), audit.KindDenied); e.Action != audit.ActionPut {
		t.Fatalf("refusal entry: %+v", e)
	}
	// A wrong password: the approval, then lock-failed.
	mark := len(le.events(t))
	if _, err := le.c.Put(PutArgs{ID: m.ID}, map[string][]byte{"pin": lockVal2}, wrongPW, nil); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	wantEntries(t, le.since(t, mark), [3]string{audit.KindPut, audit.ActionPut, "presence-approved"},
		[3]string{audit.KindDenied, audit.ActionLockFailed, "wrong-lock-password"})
	if le.fails(m.ID) != 1 {
		t.Fatalf("failures: %d", le.fails(m.ID))
	}
	// Inside the backoff: refused before the prompt.
	n = p.count()
	if _, err := le.c.Put(PutArgs{ID: m.ID}, map[string][]byte{"pin": lockVal2}, lockPW, nil); !errors.Is(err, ErrLockedOut) {
		t.Fatalf("inside the backoff: %v", err)
	}
	if p.count() != n {
		t.Fatal("prompted inside the backoff")
	}
	le.h.advance(time.Hour)
	mark = len(le.events(t))
	if _, err := le.c.Put(PutArgs{ID: m.ID}, map[string][]byte{"pin": lockVal2}, lockPW, nil); err != nil {
		t.Fatalf("right password: %v", err)
	}
	wantEntries(t, le.since(t, mark), [3]string{audit.KindPut, audit.ActionPut, "presence-approved"},
		[3]string{audit.KindPut, audit.ActionPut, ""})
	if v, _, err := le.c.RevealField("safe", "pin", lockPW); err != nil || !bytes.Equal(v, lockVal2) {
		t.Fatalf("new locked value: %q %v", v, err)
	}
	if v, _, _ := le.c.RevealField("safe", "note", nil); string(v) != "bye" {
		t.Fatalf("note: %q", v)
	}
}

// P4: a put whose final item has locked fields and no lock takes a new
// lock password, for new and existing items alike, and is recorded as a
// put followed by a lock-set.
func TestPutCreatingLockAuditedAsLockSet(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	mark := len(le.events(t))
	m := le.lockedItem(t)
	evs := le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindPut, audit.ActionPut, ""}, [3]string{audit.KindItemLock, audit.ActionLockSet, ""})
	if evs[1].ItemID != m.ID || evs[1].Field != "pin" {
		t.Fatalf("lock-set entry: %+v", evs[1])
	}

	gh := mustShow(t, le.c, "github")
	raise := []FieldSpec{fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelLocked)}
	n := p.count()
	if _, err := le.c.Put(PutArgs{ID: gh.ID, Fields: raise}, nil, nil, nil); !errors.Is(err, ErrLockPasswordRequired) || p.count() != n {
		t.Fatalf("raise without a new lock password: %v, %d prompts", err, p.count()-n)
	}
	mark = len(le.events(t))
	if _, err := le.c.Put(PutArgs{ID: gh.ID, Fields: raise}, nil, nil, lockPW); err != nil {
		t.Fatalf("raise: %v", err)
	}
	evs = le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindPut, audit.ActionFieldProtectionChange, ""},
		[3]string{audit.KindItemLock, audit.ActionLockSet, ""})
	if evs[1].ItemID != gh.ID || evs[1].Field != "password" {
		t.Fatalf("lock-set entry: %+v", evs[1])
	}
	if v, _, err := le.c.RevealField("github", "password", lockPW); err != nil || string(v) != "hunter2" {
		t.Fatalf("raised value: %q %v", v, err)
	}
}

// Ruling c3 (mirror of P4): a put that drops the item's lock (every
// locked field lowered) is recorded as the put, then a lock-remove.
func TestPutDroppingLockAuditedAsLockRemove(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	lower := []FieldSpec{fs("note", vault.KindText, vault.LevelPlain), fs("pin", vault.KindPassword, vault.LevelSecret)}
	mark := len(le.events(t))
	got, err := le.c.Put(PutArgs{ID: m.ID, Fields: lower}, nil, lockPW, nil)
	if err != nil || got.Locked {
		t.Fatalf("lower: %+v %v", got, err)
	}
	evs := le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindPut, audit.ActionFieldProtectionChange, "presence-approved"},
		[3]string{audit.KindPut, audit.ActionFieldProtectionChange, ""},
		[3]string{audit.KindItemLock, audit.ActionLockRemove, ""})
	if evs[2].ItemID != m.ID || evs[2].Field != "pin" {
		t.Fatalf("lock-remove entry: %+v", evs[2])
	}
	if v, _, err := le.c.RevealField("safe", "pin", nil); err != nil || !bytes.Equal(v, lockVal) {
		t.Fatalf("lowered value: %q %v", v, err)
	}
	// A put that keeps the lock (a new locked value) writes no lock entry.
	m2 := le.lockedItem2(t)
	mark = len(le.events(t))
	if _, err := le.c.Put(PutArgs{ID: m2.ID}, map[string][]byte{"pin": lockVal2}, lockPW, nil); err != nil {
		t.Fatal(err)
	}
	wantEntries(t, le.since(t, mark), [3]string{audit.KindPut, audit.ActionPut, "presence-approved"},
		[3]string{audit.KindPut, audit.ActionPut, ""})
}

// lockedItem2 is lockedItem under the name "safe2".
func (le *lockEnv) lockedItem2(t *testing.T) ItemMeta {
	t.Helper()
	m, err := le.c.Put(PutArgs{Name: "safe2", Type: "custom", Fields: []FieldSpec{
		fs("pin", vault.KindPassword, vault.LevelLocked)}}, map[string][]byte{"pin": lockVal}, nil, lockPW)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// validArgs: the new lock password rules are checked before any prompt,
// with a fixed message that never echoes the password.
func TestNewLockPasswordRulesBeforePrompt(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	le.lockedItem(t)
	n, d := p.count(), le.h.count()
	check := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrBadRequest) || strings.Contains(err.Error(), string(shortPW)) ||
			strings.Contains(err.Error(), string(lockPW)) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err := le.c.Put(PutArgs{Name: "x", Type: "custom", Fields: []FieldSpec{fs("k", vault.KindPassword, vault.LevelLocked)}},
		map[string][]byte{"k": lockVal}, nil, shortPW)
	check("short new lock password on put", err)
	check("short new lock password on set", le.c.ItemLockSet("github", []string{"password"}, shortPW))
	check("short new lock password on change", le.c.ItemLockChange("safe", lockPW, shortPW))
	check("same password on change", le.c.ItemLockChange("safe", lockPW, lockPW))
	if p.count() != n || le.h.count() != d {
		t.Fatalf("prompts %d, derivations %d", p.count()-n, le.h.count()-d)
	}
}

// After every lock operation above, neither the audit log nor any error
// sent to a client holds a lock password or a field value.
func TestNoSecretsInAuditOrErrors(t *testing.T) {
	p := &switchPresence{}
	le := newLockEnv(t, p)
	m := le.lockedItem(t)
	c := le.c
	c.RevealField("safe", "pin", nil)
	c.RevealField("safe", "pin", wrongPW)
	c.RevealField("safe", "pin", lockPW) // backed off
	le.h.advance(time.Hour)
	c.CopyField("safe", "pin", lockPW)
	c.Put(PutArgs{ID: m.ID}, map[string][]byte{"pin": lockVal2}, wrongPW, nil)
	le.h.advance(time.Hour)
	c.Put(PutArgs{ID: m.ID}, map[string][]byte{"pin": lockVal2}, lockPW, nil)
	c.ItemLockChange("safe", lockPW, shortPW)
	c.ItemLockChange("safe", lockPW, lockPW2)
	c.ItemLockSet("github", []string{"password"}, shortPW)
	c.ItemLockSet("github", []string{"password"}, lockPW)
	p.set(true)
	c.RevealField("github", "password", lockPW)
	p.set(false)
	c.ItemLockRemove("github", wrongPW)
	le.h.advance(time.Hour)
	c.ItemLockRemove("github", lockPW)
	c.Put(PutArgs{Name: "y", Type: "custom", Fields: []FieldSpec{fs("k", vault.KindPassword, vault.LevelLocked)}},
		map[string][]byte{"k": lockVal}, nil, shortPW)

	// The hook runs after each response is written: one more round trip on
	// this connection makes sure it saw the last answer above.
	if _, err := c.Status(); err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(le.logPath)
	if err != nil {
		t.Fatal(err)
	}
	le.mu.Lock()
	errs := strings.Join(le.errs, "\n")
	le.mu.Unlock()
	if !strings.Contains(errs, ErrWrongLockPassword.Error()) {
		t.Fatalf("the scenario did not run: %q", errs)
	}
	for _, s := range [][]byte{lockPW, lockPW2, wrongPW, shortPW, lockVal, lockVal2, []byte("hunter2")} {
		if bytes.Contains(log, s) {
			t.Fatalf("audit log holds %q", s)
		}
		if strings.Contains(errs, string(s)) {
			t.Fatalf("an error holds %q", s)
		}
	}
}
