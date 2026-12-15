package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw/soft"
)

// shortUIWait shortens the ui-events wait for the length of a test.
func shortUIWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := uiEventsWait
	uiEventsWait = d
	t.Cleanup(func() { uiEventsWait = old })
}

// poll long-polls until it has seen n events after after.
func poll(t *testing.T, c *Client, after uint64, n int) []UIEvent {
	t.Helper()
	got, err := pollE(c, after, n)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// pollE is poll for another goroutine: it reports instead of failing.
func pollE(c *Client, after uint64, n int) ([]UIEvent, error) {
	var got []UIEvent
	for deadline := time.Now().Add(prompt); len(got) < n; {
		if time.Now().After(deadline) {
			return got, fmt.Errorf("saw %d of %d events: %+v", len(got), n, got)
		}
		r, err := c.UIEvents(after)
		if err != nil {
			return got, err
		}
		got = append(got, r.Events...)
		after = r.Seq
	}
	return got, nil
}

func TestUIEventsLockUnlock(t *testing.T) {
	shortUIWait(t, 200*time.Millisecond)
	e := newEnv(t, soft.NewPresence(true), 0)
	c, poller := e.client(t), e.client(t)
	start, err := poller.UIEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		evs []UIEvent
		err error
	}
	res := make(chan result, 1)
	go func() {
		evs, err := pollE(poller, start.Seq, 2)
		res <- result{evs, err}
	}()
	time.Sleep(50 * time.Millisecond) // the poller is waiting
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	rr := <-res
	if rr.err != nil {
		t.Fatal(rr.err)
	}
	got := rr.evs
	if got[0].Kind != "unlocked" || got[1].Kind != "locked" {
		t.Fatalf("events %+v, want unlocked then locked", got)
	}
	if !(start.Seq < got[0].Seq && got[0].Seq < got[1].Seq) {
		t.Fatalf("seqs do not increase: start %d, %+v", start.Seq, got)
	}
}

func TestUIEventsItemsChanged(t *testing.T) {
	shortUIWait(t, 200*time.Millisecond)
	e, c := wipeEnv(t)
	start, err := c.UIEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	m, err := putMain(c, PutArgs{Name: "aws", Type: "token"}, []byte("AKIA-secret-value"))
	if err != nil {
		t.Fatal(err)
	}
	got := poll(t, e.client(t), start.Seq, 1)
	if got[0].Kind != "items-changed" || len(got[0].Items) != 1 || got[0].Items[0] != m.ID {
		t.Fatalf("event %+v, want items-changed [%s]", got[0], m.ID)
	}
	if err := c.Delete(m.ID); err != nil {
		t.Fatal(err)
	}
	got = poll(t, c, got[0].Seq, 1)
	if got[0].Kind != "items-changed" || len(got[0].Items) != 1 || got[0].Items[0] != m.ID {
		t.Fatalf("delete event %+v", got[0])
	}
}

func TestUIEventsTimeout(t *testing.T) {
	shortUIWait(t, 100*time.Millisecond)
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	first, err := c.UIEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	r, err := c.UIEvents(first.Seq)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Events) != 0 || r.Missed || r.Seq != first.Seq {
		t.Fatalf("idle poll = %+v", r)
	}
	if d := time.Since(t0); d < 80*time.Millisecond || d > prompt {
		t.Fatalf("idle poll answered after %v, want about 100 ms", d)
	}
}

func TestUIEventsMissed(t *testing.T) {
	shortUIWait(t, 100*time.Millisecond)
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	for range uiRingSize + 5 {
		e.srv.ui.emit("locked", nil)
	}
	r, err := c.UIEvents(2)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Missed || r.Seq != uiRingSize+5 {
		t.Fatalf("after fell out of the ring: %+v", r)
	}
	// A seq from an earlier agent (ahead of this one's) is missed too.
	if r, err := c.UIEvents(1 << 40); err != nil || !r.Missed {
		t.Fatalf("after ahead of the agent: %+v, %v", r, err)
	}
}

func TestUIEventsNotActivity(t *testing.T) {
	shortUIWait(t, 50*time.Millisecond)
	e := newEnv(t, soft.NewPresence(true), 200*time.Millisecond)
	c, poller := e.client(t), e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		var after uint64
		for {
			select {
			case <-stop:
				return
			default:
			}
			if r, err := poller.UIEvents(after); err == nil {
				after = r.Seq
			}
		}
	}()
	waitFor(t, "the idle lock", func() bool {
		st, err := c.Status()
		return err == nil && !st.Unlocked
	})
}

func TestUIEventsNoSecrets(t *testing.T) {
	shortUIWait(t, 100*time.Millisecond)
	e, c := wipeEnv(t)
	if _, err := putMain(c, PutArgs{Name: "aws", Type: "token"}, []byte("AKIA-secret-value"), map[string]string{"region": "eu-plain"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	r, err := e.client(t).UIEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r)
	for _, s := range []string{"AKIA", "eu-plain", "hunter2", "alice", string(pass)} {
		if strings.Contains(string(b), s) {
			t.Fatalf("ui-events carries %q: %s", s, b)
		}
	}
	if len(r.Events) < 2 {
		t.Fatalf("events %s", b)
	}
}

func TestUICaptureAudited(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	if err := c.UICapture(false); err != nil { // locked: unkeyed
		t.Fatal(err)
	}
	ev, ok := lastOfKind(e.events(t), audit.KindUICapture)
	if !ok || ev.Action != audit.ActionCaptureOff || ev.Decision != "allow" || ev.Method != "app" || ev.Requester == "" {
		t.Fatalf("locked capture entry %+v, %v", ev, ok)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	if err := c.UICapture(true); err != nil { // unlocked: keyed
		t.Fatal(err)
	}
	evs, err := c.AuditShow(20)
	if err != nil {
		t.Fatal(err)
	}
	var off, on bool
	for _, ev := range evs {
		if ev.Kind == audit.KindUICapture {
			off = off || ev.Action == audit.ActionCaptureOff
			on = on || ev.Action == audit.ActionCaptureOn && ev.Keyed
		}
	}
	if !off || !on {
		t.Fatalf("audit-show lacks the capture entries (off %v, keyed on %v): %+v", off, on, evs)
	}
	if err := c.UICapture(true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call(Request{Op: "ui-capture", Args: map[string]string{"excluded": "maybe"}}); err != nil {
		t.Fatal(err)
	}
	if r, _ := c.Call(Request{Op: "ui-capture", Args: map[string]string{"excluded": "maybe"}}); r.OK {
		t.Fatal("ui-capture accepted excluded=maybe")
	}
}

func TestLockWipeNotBlockedByUIEvents(t *testing.T) {
	shortUIWait(t, 10*time.Second)
	e, c := wipeEnv(t)
	start, err := c.UIEvents(0)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 10 {
		p := e.client(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.UIEvents(start.Seq)
		}()
	}
	time.Sleep(100 * time.Millisecond) // the pollers are waiting
	vs := make(chan any, 1)
	e.srv.mu.Lock()
	v := e.srv.v
	e.srv.mu.Unlock()
	vs <- v
	t0 := time.Now()
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > lockWriteDeadline {
		t.Fatalf("lock took %v with pollers waiting (bound %v)", d, lockWriteDeadline)
	}
	if !v.Wiped() {
		t.Fatal("vault not wiped")
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done: // every poller saw "locked"
	case <-time.After(prompt):
		t.Fatal("pollers were not woken by the lock")
	}
}

// A process repeating ui-capture cannot flood the log: like a refusal, it
// is written once per window per requester and action, the rest counted.
func TestUICaptureRateLimited(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	c := e.client(t)
	for range 30 {
		if err := c.UICapture(false); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, ev := range e.events(t) {
		if ev.Kind == audit.KindUICapture {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("30 ui-capture calls wrote %d entries, want 1", n)
	}
}

// Status says when there is no vault, so the desktop app can say how to
// make one (desktop spec §3).
func TestStatusNoVault(t *testing.T) {
	e := newEnv(t, soft.NewPresence(true), 0)
	if st, err := e.client(t).Status(); err != nil || st.NoVault {
		t.Fatalf("with a vault: %+v, %v", st, err)
	}
	e2 := newEnv(t, soft.NewPresence(true), 0, func(s *Server) { s.Vault += ".none" })
	if st, err := e2.client(t).Status(); err != nil || !st.NoVault || st.Unlocked {
		t.Fatalf("without a vault: %+v, %v", st, err)
	}
}
