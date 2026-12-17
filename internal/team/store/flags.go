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

// maxFlagFile caps a flags file: its count, then each flag as Bytes with
// the time it was stored.
const maxFlagFile = 4 + maxFlagBatch*(4+chain.MaxFlag+8)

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

// encodeFlags is a flags file: U32 n ‖ n × (Bytes(flag) ‖ U64 made),
// made(f) the time the flag was stored.
func encodeFlags(fs []chain.Flag, made func(chain.Flag) int64) []byte {
	var e wire.Enc
	e.U32(uint32(len(fs)))
	for _, f := range fs {
		e.Bytes(f.Marshal())
		e.U64(uint64(made(f)))
	}
	return e.Out()
}

func decodeFlags(b []byte) ([]chain.Flag, []int64, error) {
	d := wire.NewDec(b, maxFlagFile)
	n := d.U32()
	if n > maxFlagBatch {
		return nil, nil, fmt.Errorf("%d flags", n)
	}
	var out []chain.Flag
	var made []int64
	for range n {
		fb := d.Bytes(chain.MaxFlag)
		at := int64(d.U64())
		if d.Err() != nil {
			break
		}
		f, err := chain.UnmarshalFlag(fb)
		if err != nil {
			return nil, nil, err
		}
		out, made = append(out, f), append(made, at)
	}
	if err := d.Done(); err != nil {
		return nil, nil, err
	}
	return out, made, nil
}

// addFlagLocked indexes f, merged with a flag the same but for its time
// (the latest kept); it is open unless its item has a newer version.
// s.mu held.
func (s *Store) addFlagLocked(f chain.Flag, made int64) {
	k := keyOfFlag(f)
	s.flagMade[k] = max(s.flagMade[k], made)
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
		fs, made, err := decodeFlags(b)
		if err != nil {
			return fmt.Errorf("%w: flags %s: %v", ErrCorrupt, n, err)
		}
		for j, f := range fs {
			s.addFlagLocked(f, made[j])
		}
		s.flagN = max(s.flagN, i+1)
	}
	return nil
}

// AddFlags durably stores a batch of flags, stored at made (Unix seconds,
// kept with each: a flag ages from the latest of its Time, made and its
// resolution, PruneFlags): one atomic file per batch (a batch over
// maxFlagBatch takes more than one). A flag the store holds already, but
// for its time, is merged with it (the later made kept). On error no flag
// of the file that failed is indexed (files written before it stay: a
// flag is harmless where it was not needed). An empty batch writes
// nothing.
func (s *Store) AddFlags(fs []chain.Flag, made int64) error {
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
		if err := writeAtomic(filepath.Join(s.flagsDir(), num(s.flagN)), encodeFlags(part, func(chain.Flag) int64 { return made })); err != nil {
			return err
		}
		s.flagN++
		for _, f := range part {
			s.addFlagLocked(f, made)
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
// from the latest of that, the flag's own Time and the time it was stored
// (a release's flag made at a removal after the release was superseded
// runs from the removal, Minor 7). A flag whose resolving version's time
// is not known (written reports false: a version with no chain record)
// is pruned only when its own Time and stored time are both before
// unknownBefore (a second window, Minor 8). The remaining flags are written anew, one file per
// maxFlagBatch, then the older files removed (a crash between leaves
// both, merged at Open: the pruned flags back, to be pruned again). It
// walks every resolved flag: call it rarely (hourly). written is called
// with the store's lock held: it must not call the store. It returns the
// number pruned; on error nothing is pruned in memory.
func (s *Store) PruneFlags(before, unknownBefore int64, written func(item [16]byte, v uint64) (int64, bool)) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := make(map[flagKey]bool)
	for k, f := range s.flagAll {
		age := max(f.Time, s.flagMade[k])
		if age >= before || s.items[f.Item] <= f.V {
			continue
		}
		if at, ok := written(f.Item, f.V+1); ok && at < before || !ok && age < unknownBefore {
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
		if err := writeAtomic(filepath.Join(s.flagsDir(), num(s.flagN)), encodeFlags(part, func(f chain.Flag) int64 { return s.flagMade[keyOfFlag(f)] })); err != nil {
			return 0, err // the old files hold every flag still
		}
		s.flagN++
	}
	for k := range gone {
		f := s.flagAll[k]
		delete(s.flagAll, k)
		delete(s.flagMade, k)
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
