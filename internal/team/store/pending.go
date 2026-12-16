package store

import (
	"cmp"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// PendingEntry is a proposed log entry waiting for its co-signatures (R1,
// PF3-1). It lives apart from the log: the log holds only entries
// teamlog.Apply accepted. ID is the entry's teamlog.EntryHash, Entry its
// encoding with the signatures so far (the proposer's first), Created the
// proposal time (Unix seconds).
type PendingEntry struct {
	ID       [32]byte
	Proposer [32]byte
	Entry    []byte
	Created  int64
}

const maxPendingFile = 8 + 32 + 4 + proto.MaxPendingEntry

func (s *Store) pendingPath(id [32]byte) string {
	return filepath.Join(s.dir, "pending", hex.EncodeToString(id[:]))
}

// indexPending loads the pending entries (called by index). Pending
// entries are proposals, not log state: a damaged file (a crash, a disk
// error) is removed and skipped rather than stopping the server, and the
// proposer proposes again.
func (s *Store) indexPending() error {
	dir := filepath.Join(s.dir, "pending")
	ns, err := names(dir)
	if err != nil {
		return err
	}
	for _, n := range ns {
		p, ok := readPending(filepath.Join(dir, n), n)
		if !ok {
			_ = os.Remove(filepath.Join(dir, n))
			continue
		}
		s.pend[p.ID] = p
	}
	return nil
}

func readPending(path, name string) (PendingEntry, bool) {
	id, err := hex.DecodeString(name)
	if err != nil || len(id) != 32 {
		return PendingEntry{}, false
	}
	b, err := readFile(path, maxPendingFile)
	if err != nil {
		return PendingEntry{}, false
	}
	d := wire.NewDec(b, maxPendingFile)
	p := PendingEntry{ID: [32]byte(id), Created: int64(d.U64())}
	copy(p.Proposer[:], d.Fixed(32))
	p.Entry = d.Bytes(proto.MaxPendingEntry)
	if d.Done() != nil || len(p.Entry) == 0 {
		return PendingEntry{}, false
	}
	return p, true
}

// PutPending stores a proposed entry (ErrExists if its id is held).
func (s *Store) PutPending(p PendingEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pend[p.ID]; ok {
		return ErrExists
	}
	return s.writePending(p)
}

// UpdatePending replaces the entry bytes of the pending entry id (a
// co-signature added, PF3-1), keeping its Created and Proposer, in one
// atomic write. ErrNotFound if the entry is gone.
func (s *Store) UpdatePending(id [32]byte, entry []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pend[id]
	if !ok {
		return ErrNotFound
	}
	p.Entry = entry
	return s.writePending(p)
}

// writePending writes p's file and indexes it. Call with s.mu held.
func (s *Store) writePending(p PendingEntry) error {
	if len(p.Entry) == 0 || len(p.Entry) > proto.MaxPendingEntry {
		return wire.ErrTooLong // readPending would drop it at the next Open
	}
	var e wire.Enc
	e.U64(uint64(p.Created))
	e.Fixed(p.Proposer[:])
	e.Bytes(p.Entry)
	if err := writeAtomic(s.pendingPath(p.ID), e.Out()); err != nil {
		return err
	}
	p.Entry = slices.Clone(p.Entry)
	s.pend[p.ID] = p
	return nil
}

// Pending returns the pending entries, oldest first (ties by id).
func (s *Store) Pending() []PendingEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PendingEntry, 0, len(s.pend))
	for _, p := range s.pend {
		p.Entry = slices.Clone(p.Entry)
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b PendingEntry) int {
		if c := cmp.Compare(a.Created, b.Created); c != 0 {
			return c
		}
		return strings.Compare(string(a.ID[:]), string(b.ID[:]))
	})
	return out
}

// PendingByID returns one pending entry (ErrNotFound if none).
func (s *Store) PendingByID(id [32]byte) (PendingEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pend[id]
	if !ok {
		return PendingEntry{}, ErrNotFound
	}
	p.Entry = slices.Clone(p.Entry)
	return p, nil
}

// DropPending removes a pending entry (none: no error).
func (s *Store) DropPending(id [32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pend[id]; !ok {
		return nil
	}
	if err := os.Remove(s.pendingPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(s.pend, id)
	return nil
}

// Items returns the id of every stored item, ascending.
func (s *Store) Items() [][16]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][16]byte, 0, len(s.items))
	for id := range s.items {
		out = append(out, id)
	}
	slices.SortFunc(out, func(a, b [16]byte) int { return strings.Compare(string(a[:]), string(b[:])) })
	return out
}
