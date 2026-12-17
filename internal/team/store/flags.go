package store

import (
	"fmt"
	"path/filepath"
	"slices"

	"coffer/internal/team/chain"
	"coffer/internal/team/wire"
)

// Rotation flags (P6-16): at a removal the server flags the item versions
// the removed key could open. Each batch of flags is one file,
// flags/<num(i)>, written in one atomic step; Open reads them all into
// memory, where a flag repeated (the same item, version, member and
// reason) is kept once, with its latest time. Flags are never deleted: a
// flag is resolved by a newer version of its item, which the server
// judges when it lists them.

// maxFlagBatch caps the flags of one file; AddFlags splits a larger batch.
const maxFlagBatch = 1 << 16

// maxFlagFile caps a flags file: its count, then each flag as Bytes.
const maxFlagFile = 4 + maxFlagBatch*(4+chain.MaxFlag)

// flagKey is what makes two flags the same.
type flagKey struct {
	item   [16]byte
	v      uint64
	member [32]byte
	reason uint8
}

func keyOfFlag(f chain.Flag) flagKey { return flagKey{f.Item, f.V, f.Member, f.Reason} }

func (s *Store) flagsDir() string { return filepath.Join(s.dir, "flags") }

func encodeFlags(fs []chain.Flag) []byte {
	var e wire.Enc
	e.U32(uint32(len(fs)))
	for _, f := range fs {
		e.Bytes(f.Marshal())
	}
	return e.Out()
}

func decodeFlags(b []byte) ([]chain.Flag, error) {
	d := wire.NewDec(b, maxFlagFile)
	n := d.U32()
	if n > maxFlagBatch {
		return nil, fmt.Errorf("%d flags", n)
	}
	var out []chain.Flag
	for range n {
		fb := d.Bytes(chain.MaxFlag)
		if d.Err() != nil {
			break
		}
		f, err := chain.UnmarshalFlag(fb)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := d.Done(); err != nil {
		return nil, err
	}
	return out, nil
}

// addFlagLocked indexes f, merged with a flag the same but for its time.
// s.mu held.
func (s *Store) addFlagLocked(f chain.Flag) {
	k := keyOfFlag(f)
	if i, ok := s.flagIdx[k]; ok {
		if f.Time > s.flags[i].Time {
			s.flags[i] = f
		}
		return
	}
	s.flagIdx[k] = len(s.flags)
	s.flags = append(s.flags, f)
}

// indexFlags reads every flags file (Open).
func (s *Store) indexFlags() error {
	ns, err := names(s.flagsDir())
	if err != nil {
		return err
	}
	for _, n := range ns {
		i, ok := parseNum(n)
		if !ok {
			return fmt.Errorf("%w: unexpected flags file %s", ErrCorrupt, n)
		}
		b, err := readFile(filepath.Join(s.flagsDir(), n), maxFlagFile)
		if err != nil {
			return fmt.Errorf("%w: flags %s: %v", ErrCorrupt, n, err)
		}
		fs, err := decodeFlags(b)
		if err != nil {
			return fmt.Errorf("%w: flags %s: %v", ErrCorrupt, n, err)
		}
		for _, f := range fs {
			s.addFlagLocked(f)
		}
		s.flagN = max(s.flagN, i+1)
	}
	return nil
}

// AddFlags durably stores a batch of flags: one atomic file per batch (a
// batch over maxFlagBatch takes more than one). A flag the store holds
// already, but for its time, is merged with it. On error no flag of the
// file that failed is indexed (files written before it stay: a flag is
// harmless where it was not needed). An empty batch writes nothing.
func (s *Store) AddFlags(fs []chain.Flag) error {
	for _, f := range fs {
		if _, err := chain.UnmarshalFlag(f.Marshal()); err != nil {
			return fmt.Errorf("flag of item %x: %w", f.Item[:4], err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(fs) > 0 {
		part := fs[:min(len(fs), maxFlagBatch)]
		fs = fs[len(part):]
		if err := ensureDir(s.flagsDir()); err != nil {
			return err
		}
		if err := writeAtomic(filepath.Join(s.flagsDir(), num(s.flagN)), encodeFlags(part)); err != nil {
			return err
		}
		s.flagN++
		for _, f := range part {
			s.addFlagLocked(f)
		}
	}
	return nil
}

// Flags returns every stored flag, each once (merged by item, version,
// member and reason, with the latest time), in chain.CompareFlags order.
// The slice is a copy.
func (s *Store) Flags() []chain.Flag {
	s.mu.Lock()
	out := slices.Clone(s.flags)
	s.mu.Unlock()
	slices.SortFunc(out, chain.CompareFlags)
	return out
}
