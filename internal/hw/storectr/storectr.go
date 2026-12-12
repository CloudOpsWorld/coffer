// Package storectr is the machine rollback counter kept in a per-user
// store with an identity: the DPAPI-protected file of package winhw and the
// Keychain item of package machw (final-review C1, controller ruling
// "final C1").
//
// Each store carries a random 8-byte id, and a vault header written under
// it names the store in its counter kind ("dpapi:<16 hex>"). A store that
// cannot be read (its DPAPI key lost, the file or item replaced) can then
// be moved aside by a recovery-key restore (`coffer restore --force`),
// never deleted, and a new store with a new id created: every file naming
// the old id is refused from then on, even where its counter value would
// line up with the new store's.
//
// Migration. A store written before ids existed (format v1: magic, value)
// has no id, and the files it guards name the bare family ("dpapi"). Such
// a store is upgraded in place to v2 (same value, new id, legacy flag set)
// by its next increment or provisioning; a bare-family file is accepted
// only by a v1 store or a v2 store with the legacy flag (its value carried
// over, so the rollback check still holds). A store created fresh (a new
// machine, or a restore that replaced an unreadable store) never has the
// flag: an old bare-family copy whose counter happened to match the new
// store's small value is refused.
package storectr

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"coffer/internal/hw"
)

const (
	magicV1 = "coffer-ctr-v1\x00"
	magicV2 = "coffer-ctr-v2\x00"
	idLen   = 8
	lenV1   = len(magicV1) + 8
	lenV2   = len(magicV2) + idLen + 1 + 8

	flagLegacy = 1 // v2 flags: upgraded from v1, bare-family files accepted
)

// Store is the raw storage of one counter store. Get returns the store's
// plaintext (found false if there is none); an error from Get means the
// store exists but cannot be read, and should match hw.ErrHardwareGone if
// it is unreadable for good (DPAPI key lost, replaced item). Put writes
// data (exists: whether Get found a store), durably. MoveAside moves the
// store out of the way without deleting it and says where it went ("" if
// there was nothing to move).
type Store interface {
	Get() (data []byte, found bool, err error)
	Put(data []byte, exists bool) error
	MoveAside() (string, error)
}

// UnreadableError: the store exists but its content is not a coffer
// counter. It matches hw.ErrHardwareGone.
type UnreadableError struct{ Family, Why string }

func (e *UnreadableError) Error() string {
	return fmt.Sprintf("the %s rollback counter cannot be read (%s); refusing it. If it is lost for good, restore the "+
		"vault from a backup with `coffer restore --force <backup>` and the recovery key: that moves the unreadable "+
		"counter aside and starts a new one", e.Family, e.Why)
}

func (e *UnreadableError) Is(target error) bool { return target == hw.ErrHardwareGone }

// state is a decoded store.
type state struct {
	found  bool
	v2     bool
	id     [idLen]byte
	legacy bool
	value  uint64
}

func (s state) idHex() string { return hex.EncodeToString(s.id[:]) }

// Counter is a counter family member: unbound (the machine's counter,
// whatever store it has now) or bound to the store a vault header names.
// It implements hw.Counter, hw.KindedCounter, hw.BindableCounter,
// hw.ProvisionedCounter and hw.ReplaceableCounter.
type Counter struct {
	mu       *sync.Mutex // shared by every instance over the same store
	st       Store
	family   string
	strength hw.Strength
	// bound: 0 unbound; boundBare: the bare family (a file written before
	// store ids); boundID: the store with id.
	bound int
	id    [idLen]byte
}

const (
	unbound = iota
	boundBare
	boundID
)

// New returns the unbound counter of family (the kind prefix, e.g.
// "dpapi") over st, reporting strength.
//
// Precondition (as for every machine counter): Increment is a
// read-modify-write of the store and is only safe while the caller holds
// store.Lock on the vault path (the vault does on every save); the mutex
// covers only callers sharing this instance or its bound copies.
func New(family string, st Store, strength hw.Strength) *Counter {
	return &Counter{mu: new(sync.Mutex), st: st, family: family, strength: strength}
}

func (c *Counter) Strength() hw.Strength { return c.strength }

func (c *Counter) load() (state, error) {
	b, found, err := c.st.Get()
	if err != nil {
		return state{}, err
	}
	if !found {
		return state{}, nil
	}
	switch {
	case len(b) == lenV1 && bytes.HasPrefix(b, []byte(magicV1)):
		return state{found: true, value: binary.BigEndian.Uint64(b[len(magicV1):])}, nil
	case len(b) == lenV2 && bytes.HasPrefix(b, []byte(magicV2)):
		s := state{found: true, v2: true}
		p := b[len(magicV2):]
		copy(s.id[:], p[:idLen])
		flags := p[idLen]
		if flags&^flagLegacy != 0 {
			break
		}
		s.legacy = flags&flagLegacy != 0
		s.value = binary.BigEndian.Uint64(p[idLen+1:])
		return s, nil
	}
	return state{}, &UnreadableError{Family: c.family, Why: fmt.Sprintf("unexpected content (%d bytes)", len(b))}
}

func encode(s state) []byte {
	b := append([]byte(magicV2), s.id[:]...)
	var flags byte
	if s.legacy {
		flags |= flagLegacy
	}
	b = append(b, flags)
	return binary.BigEndian.AppendUint64(b, s.value)
}

// ReplacedError: the store a vault header names is not this machine's
// store any more (a restore replaced it, or the file names a store of
// another machine). It matches hw.ErrCounterReplaced and
// hw.ErrHardwareGone.
type ReplacedError struct{ Family, Named, Have string }

func (e *ReplacedError) Error() string {
	return fmt.Sprintf("the file names %s counter store %s, but this machine's %s counter store is %s", e.Family,
		e.Named, e.Family, e.Have)
}

func (e *ReplacedError) Is(target error) bool {
	return target == hw.ErrCounterReplaced || target == hw.ErrHardwareGone
}

// check verifies that s is the store a bound counter names.
func (c *Counter) check(s state) error {
	if c.bound == unbound {
		return nil
	}
	if !s.found {
		return fmt.Errorf("%w: the %s counter store is missing", hw.ErrHardwareGone, c.family)
	}
	have := "a store from before store ids"
	if s.v2 {
		have = s.idHex()
		if !s.legacy {
			have += " (created fresh, not carried over from a store without an id)"
		}
	}
	switch c.bound {
	case boundBare:
		if s.v2 && !s.legacy {
			return &ReplacedError{Family: c.family, Named: "from before store ids", Have: have}
		}
	case boundID:
		if !s.v2 || s.id != c.id {
			return &ReplacedError{Family: c.family, Named: hex.EncodeToString(c.id[:]), Have: have}
		}
	}
	return nil
}

func (c *Counter) Read() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return 0, err
	}
	if err := c.check(s); err != nil {
		return 0, err
	}
	return s.value, nil
}

// Increment steps the counter. A bound counter never creates a store; an
// unbound one creates a fresh store (new id) if there is none. A store
// without an id is upgraded to one (same value, new id, legacy flag).
func (c *Counter) Increment() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return 0, err
	}
	if err := c.check(s); err != nil {
		return 0, err
	}
	if s.value == ^uint64(0) {
		return 0, fmt.Errorf("the %s counter is exhausted", c.family)
	}
	n, err := c.upgraded(s)
	if err != nil {
		return 0, err
	}
	n.value++
	if err := c.st.Put(encode(n), s.found); err != nil {
		return 0, fmt.Errorf("write the %s counter: %w", c.family, err)
	}
	return n.value, nil
}

// upgraded returns s as a v2 store: a new id for a missing store (no
// legacy flag) or a v1 store (legacy flag, value kept).
func (c *Counter) upgraded(s state) (state, error) {
	if s.v2 {
		return s, nil
	}
	n := state{found: true, v2: true, legacy: s.found, value: s.value}
	if _, err := rand.Read(n.id[:]); err != nil {
		return state{}, err
	}
	return n, nil
}

// CounterKind names the store: "<family>:<id>" for a bound-to-id counter,
// and for the others the store as it is now (the bare family if it has no
// id yet, or cannot be read).
func (c *Counter) CounterKind() string {
	if c.bound == boundID {
		return c.family + ":" + hex.EncodeToString(c.id[:])
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil || !s.v2 {
		return c.family
	}
	if c.bound == boundBare && !s.legacy {
		return c.family // not ours: Read refuses it anyway
	}
	return c.family + ":" + s.idHex()
}

// Bind returns the counter bound to the store kind names: the bare family
// (files from before store ids) or "<family>:<16 hex>".
func (c *Counter) Bind(kind string) (hw.Counter, bool) {
	if kind == c.family {
		return &Counter{mu: c.mu, st: c.st, family: c.family, strength: c.strength, bound: boundBare}, true
	}
	h, ok := strings.CutPrefix(kind, c.family+":")
	if !ok || len(h) != 2*idLen || strings.ToLower(h) != h {
		return nil, false
	}
	var id [idLen]byte
	if _, err := hex.Decode(id[:], []byte(h)); err != nil {
		return nil, false
	}
	return &Counter{mu: c.mu, st: c.st, family: c.family, strength: c.strength, bound: boundID, id: id}, true
}

// InUse: the store exists, holds a value and (bound) is the one named. A
// missing store is hw.ErrHardwareGone ("not set up"), never (false, nil).
func (c *Counter) InUse() (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return false, err
	}
	if err := c.check(s); err != nil {
		return false, err
	}
	if !s.found || s.value == 0 {
		return false, fmt.Errorf("%w: the %s counter is not set up on this machine", hw.ErrHardwareGone, c.family)
	}
	return true, nil
}

// Provision returns the counter bound to this machine's store, creating
// the store durably at value 1 if there is none (ruling T11 I2: before any
// vault file names it, so a crash between a vault write and its increment
// is a catch-up, never "counter gone"), and giving a store without an id
// its id (value kept, legacy flag). An unreadable store is an error
// (matching hw.ErrHardwareGone); only ReplaceStore, from a recovery-key
// restore, moves it aside.
func (c *Counter) Provision() (hw.Counter, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.load()
	if err != nil {
		return nil, err
	}
	if c.bound != unbound {
		if err := c.check(s); err != nil {
			return nil, err
		}
	}
	if !s.found || !s.v2 || s.value == 0 {
		n, err := c.upgraded(s)
		if err != nil {
			return nil, err
		}
		if n.value == 0 {
			n.value = 1
		}
		if err := c.st.Put(encode(n), s.found); err != nil {
			return nil, fmt.Errorf("set up the %s counter: %w", c.family, err)
		}
		s = n
	}
	return &Counter{mu: c.mu, st: c.st, family: c.family, strength: c.strength, bound: boundID, id: s.id}, nil
}

// ReplaceStore moves the current store aside (never deleting it) so that
// the next Provision creates a new store with a new id; it returns where
// the old store went. Only a recovery-key restore calls it, and only for a
// store that cannot be read (hw.ReplaceableCounter).
func (c *Counter) ReplaceStore() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bound != unbound {
		return "", errors.New("storectr: only the machine's (unbound) counter can replace its store")
	}
	return c.st.MoveAside()
}
