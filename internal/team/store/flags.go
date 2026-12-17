package store

import (
	"fmt"
	"os"
	"path/filepath"

	"coffer/internal/team/chain"
	"coffer/internal/team/flagset"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// Rotation flags (P6-16): at a removal the server flags the item versions
// the removed key could open. Each batch of flags is one file,
// flags/<num(i)>, written in one atomic step; Open reads them all into
// memory, where a flag repeated (the same scope, item, version, member
// and reason) is kept once, with its latest time. A flag is resolved when
// a newer version of its item is written (PutVersion); a flag resolved
// longer ago than the rotation window is pruned (PruneFlags), the files
// then rewritten.
//
// In memory each flag is in flagAll and, by scope, in flagSets (every
// flag, ordered) and, while open, in flagOpen (ordered) and flagByItem:
// a page of a rotation list (FlagPage) costs O(page + log n), and a
// version written moves only its item's open flags.

// maxFlagBatch caps the flags of one file; AddFlags splits a larger batch.
const maxFlagBatch = 1 << 16

// maxFlagFile caps a flags file: its count, then each flag as Bytes.
const maxFlagFile = 4 + maxFlagBatch*(4+chain.MaxFlag)

// flagKey is what makes two flags the same (chain.CompareFlags' key).
type flagKey struct {
	scope  string
	item   [16]byte
	v      uint64
	member [32]byte
	reason uint8
}

func keyOfFlag(f chain.Flag) flagKey { return flagKey{f.Scope, f.Item, f.V, f.Member, f.Reason} }

// flagSetOf returns by[scope], made when missing.
func flagSetOf(by map[string]*flagset.Set, scope string) *flagset.Set {
	set := by[scope]
	if set == nil {
		set = new(flagset.Set)
		by[scope] = set
	}
	return set
}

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

// addFlagLocked indexes f, merged with a flag the same but for its time
// (the latest kept); it is open unless its item has a newer version.
// s.mu held.
func (s *Store) addFlagLocked(f chain.Flag) {
	k := keyOfFlag(f)
	cur, had := s.flagAll[k]
	if had && f.Time <= cur.Time {
		return
	}
	s.flagAll[k] = f
	flagSetOf(s.flagSets, f.Scope).Put(f)
	if s.items[f.Item] > f.V {
		return // resolved
	}
	flagSetOf(s.flagOpen, f.Scope).Put(f)
	if !had {
		s.flagByItem[f.Item] = append(s.flagByItem[f.Item], k)
	}
}

// resolveFlagsLocked closes item's open flags of versions before v (a
// version v was written). s.mu held.
func (s *Store) resolveFlagsLocked(item [16]byte, v uint64) {
	ks := s.flagByItem[item]
	if len(ks) == 0 {
		return
	}
	keep := ks[:0]
	for _, k := range ks {
		if k.v >= v {
			keep = append(keep, k)
			continue
		}
		if set := s.flagOpen[k.scope]; set != nil {
			set.Delete(s.flagAll[k])
			if set.Len() == 0 {
				delete(s.flagOpen, k.scope)
			}
		}
	}
	if len(keep) == 0 {
		delete(s.flagByItem, item)
	} else {
		s.flagByItem[item] = keep
	}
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

// Flags returns every stored flag, each once (merged by scope, item,
// version, member and reason, with the latest time), in
// chain.CompareFlags order. It walks every flag: for tests and
// diagnostics; a listing uses FlagPage.
func (s *Store) Flags() []chain.Flag {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, _ := flagset.Page(s.flagSets, nil, nil, len(s.flagAll), nil, nil)
	return out
}

// FlagPage is one page of a rotation list (P6-16): the flags of scopes
// (nil: every scope), in chain.CompareFlags order, strictly after after's
// key (nil: from the start), only the open ones unless all, at most n,
// each with its item's current version; more is set when a flag follows.
// It costs O(page + log n) (flagset.Page), however many flags are held.
func (s *Store) FlagPage(scopes []string, after *chain.Flag, all bool, n int) (page []proto.FlagView, more bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	by := s.flagOpen
	if all {
		by = s.flagSets
	}
	fs, more := flagset.Page(by, scopes, after, n, nil, &s.flagSteps)
	for _, f := range fs {
		page = append(page, proto.FlagView{Flag: f, Current: s.items[f.Item]})
	}
	return page, more
}

// PruneFlags deletes the resolved flags resolved before before (the
// rotation window's start): a flag of version v is resolved when version
// v+1 of its item is written, at written(item, v+1), and its age runs
// from the later of that and the flag's own Time (a release's flag
// resolved before the removal that made it runs from its release). A
// flag whose resolving version's time is not known (written reports
// false) is kept. The remaining flags are written anew, one file per
// maxFlagBatch, then the older files removed (a crash between leaves
// both, merged at Open: the pruned flags back, to be pruned again). It
// walks every resolved flag: call it rarely (hourly). written is called
// with the store's lock held: it must not call the store. It returns the
// number pruned; on error nothing is pruned in memory.
func (s *Store) PruneFlags(before int64, written func(item [16]byte, v uint64) (int64, bool)) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := make(map[flagKey]bool)
	for k, f := range s.flagAll {
		if f.Time >= before || s.items[f.Item] <= f.V {
			continue
		}
		if at, ok := written(f.Item, f.V+1); ok && at < before {
			gone[k] = true
		}
	}
	if len(gone) == 0 {
		return 0, nil
	}
	old, err := names(s.flagsDir())
	if err != nil {
		return 0, err
	}
	rest, _ := flagset.Page(s.flagSets, nil, nil, len(s.flagAll), func(f chain.Flag) bool { return !gone[keyOfFlag(f)] }, nil)
	for len(rest) > 0 {
		part := rest[:min(len(rest), maxFlagBatch)]
		rest = rest[len(part):]
		if err := writeAtomic(filepath.Join(s.flagsDir(), num(s.flagN)), encodeFlags(part)); err != nil {
			return 0, err // the old files hold every flag still
		}
		s.flagN++
	}
	for k := range gone {
		f := s.flagAll[k]
		delete(s.flagAll, k)
		if set := s.flagSets[k.scope]; set != nil {
			set.Delete(f)
			if set.Len() == 0 {
				delete(s.flagSets, k.scope)
			}
		}
	}
	for _, n := range old {
		if err := os.Remove(filepath.Join(s.flagsDir(), n)); err != nil && !os.IsNotExist(err) {
			return len(gone), err
		}
	}
	return len(gone), nil
}
