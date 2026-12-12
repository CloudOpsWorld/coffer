package agent

import (
	"errors"
	"strings"
	"sync"
	"testing"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/hw/soft"
	"coffer/internal/hw/storectr"
)

// flakyStore is a storectr.Store in memory whose next failPut writes fail.
type flakyStore struct {
	mu      sync.Mutex
	data    []byte
	found   bool
	failPut int
	// armed: once the store is created, the read after the next one
	// fails once (the rebasing save's read, after the move was recorded).
	armed    bool
	getsLeft int
}

func (s *flakyStore) Get() ([]byte, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.armed && s.found {
		if s.getsLeft == 0 {
			s.armed = false
			return nil, false, errors.New("device not ready (test)")
		}
		s.getsLeft--
	}
	return append([]byte(nil), s.data...), s.found, nil
}

func (s *flakyStore) Put(d []byte, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failPut > 0 {
		s.failPut--
		return errors.New("disk full (test)")
	}
	s.data, s.found = append([]byte(nil), d...), true
	return nil
}

func (s *flakyStore) MoveAside() (string, error) { return "", errors.New("not in this test") }

// succCounter is a storectr family succeeding the soft counter (as
// package platform wraps the DPAPI counter).
type succCounter struct {
	*storectr.Counter
	prev hw.Counter
}

func (c succCounter) Previous() hw.Counter { return c.prev }

func (c succCounter) Bind(kind string) (hw.Counter, bool) {
	b, ok := c.Counter.Bind(kind)
	if !ok {
		return nil, false
	}
	return succCounter{Counter: b.(*storectr.Counter), prev: c.prev}, true
}

func (c succCounter) Provision() (hw.Counter, error) {
	p, err := c.Counter.Provision()
	if err != nil {
		return nil, err
	}
	return succCounter{Counter: p.(*storectr.Counter), prev: c.prev}, nil
}

// Final-review I2: a device upgrade whose counter set-up fails after the
// move was recorded keeps the vault unlocked on its earlier counter,
// records an "incomplete" device-upgrade entry, and can be retried; the
// vault on disk opens throughout.
func TestDeviceUpgradeCounterFailureRetry(t *testing.T) {
	st := &flakyStore{}
	e := newEnv(t, soft.NewPresence(true), 0, func(s *Server) {
		s.Counter = succCounter{Counter: storectr.New("dpapi", st, hw.StrengthSoftware), prev: s.Counter}
	})
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.armed, st.getsLeft = true, 1 // fails after the move is recorded
	st.mu.Unlock()
	err := c.DeviceUpgrade(pass)
	if err == nil || !strings.Contains(err.Error(), "did not complete") || !strings.Contains(err.Error(), "device upgrade") {
		t.Fatalf("failed upgrade: %v", err)
	}
	stt, err := c.Status()
	if err != nil || !stt.Unlocked || stt.CounterUpgrade != "dpapi" {
		t.Fatalf("status after the failed upgrade: %+v, %v; want unlocked with the move still offered", stt, err)
	}
	up, ok := lastOfKind(e.events(t), audit.KindDeviceUpgrade)
	if !ok || up.Decision != "incomplete" || !strings.Contains(up.Method, "not completed") {
		t.Fatalf("device-upgrade entry %+v", up)
	}
	// The file on disk opens after a restart of the agent too.
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("unlock after the failed upgrade: %v", err)
	}
	if ue, _ := lastOfKind(e.events(t), audit.KindUnlock); !strings.Contains(ue.Method, "did not complete") {
		t.Fatalf("unlock entry does not name the pending move: %q", ue.Method)
	}
	if err := c.DeviceUpgrade(pass); err != nil {
		t.Fatalf("retried upgrade: %v", err)
	}
	if up, _ := lastOfKind(e.events(t), audit.KindDeviceUpgrade); up.Decision != "" || !strings.Contains(up.Method, "soft → dpapi") {
		t.Fatalf("retried device-upgrade entry %+v", up)
	}
	if err := c.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Unlock(pass); err != nil {
		t.Fatalf("unlock after the completed upgrade: %v", err)
	}
}
