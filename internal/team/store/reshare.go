package store

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	fsx "coffer/internal/store"
	"coffer/internal/team/items"
	"coffer/internal/team/wire"
)

// ---- re-share epochs (P2-6, P2-13, P2-14) ----
//
// The epochs after 0 of version v of an item live in the directory
// epochs/<item>/<v>: "next" (U32: the lowest epoch number never used, so
// an abandoned number is never reused), "current" (U32: the latest
// complete epoch; absent: epoch 0) and one directory "e-<epoch>" per
// epoch. An epoch directory holds "def" (its items.ShareDef), "senders"
// (the frozen senders, ascending), "s-<sender>" (a sender's signed
// sub-shares) and "r-<holder>" (a new holder's signed record). The epoch
// directory above current that has its def is the epoch in progress; there
// is at most one. Completing an epoch writes "current" first and then
// deletes its sub-shares, every older epoch's records and the epoch-0
// records of the version file; Open finishes that cleanup after a crash.
// An older complete epoch keeps only its def and senders (public, small):
// a complete grant stays checkable against the def of its own epoch.
// The store checks no rules (the server does): it keeps the epoch numbers
// unique, one sub-share list per sender, one record per holder, and serves
// only the frozen senders' sub-shares and the current epoch's records.

// EpochRef names one epoch of one version of an item.
type EpochRef struct {
	ItemID [16]byte
	V      uint64
	Epoch  uint32
}

type epochKey struct {
	item [16]byte
	v    uint64
}

// epochState is the in-memory index of one version's epochs.
type epochState struct {
	current    uint32
	next       uint32 // lowest unused epoch number (≥ 1)
	curDef     []byte
	curSenders [][32]byte
	prog       uint32 // epoch in progress (0: none)
	progDef    []byte
	frozen     [][32]byte // ascending; nil until frozen
	sent       map[[32]byte]bool
	posted     map[[32]byte]bool
}

func (es *epochState) nextEpoch() uint32 { return max(es.next, es.current+1, 1) }

// maxSubShareFile caps a sender's stored sub-share list.
const maxSubShareFile = maxGrantFile

func (s *Store) epochsDir(item [16]byte, v uint64) string {
	return filepath.Join(s.dir, "epochs", hex.EncodeToString(item[:]), num(v))
}

func (s *Store) epochDir(item [16]byte, v uint64, epoch uint32) string {
	return filepath.Join(s.epochsDir(item, v), "e-"+num(uint64(epoch)))
}

func (s *Store) subSharePath(item [16]byte, v uint64, epoch uint32, sender [32]byte) string {
	return filepath.Join(s.epochDir(item, v, epoch), "s-"+hex.EncodeToString(sender[:]))
}

func (s *Store) recordPath(item [16]byte, v uint64, epoch uint32, holder [32]byte) string {
	return filepath.Join(s.epochDir(item, v, epoch), "r-"+hex.EncodeToString(holder[:]))
}

func u32File(n uint32) []byte { var e wire.Enc; e.U32(n); return e.Out() }

func readU32File(path string) (uint32, error) {
	b, err := readFile(path, 4)
	if err != nil {
		return 0, err
	}
	d := wire.NewDec(b, 4)
	n := d.U32()
	if err := d.Done(); err != nil {
		return 0, fmt.Errorf("%w: %s: %v", ErrCorrupt, path, err)
	}
	return n, nil
}

func encodeKeys(ks [][32]byte) []byte {
	var e wire.Enc
	e.U32(uint32(len(ks)))
	for _, k := range ks {
		e.Fixed(k[:])
	}
	return e.Out()
}

// decodeKeys reads a senders file: 1 to MaxShares key ids, strictly
// ascending.
func decodeKeys(b []byte) ([][32]byte, error) {
	d := wire.NewDec(b, 4+items.MaxShares*32)
	n := d.U32()
	if n == 0 || n > items.MaxShares {
		return nil, ErrCorrupt
	}
	out := make([][32]byte, 0, n)
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		var k [32]byte
		copy(k[:], d.Fixed(32))
		if i > 0 && bytes.Compare(out[i-1][:], k[:]) >= 0 {
			return nil, ErrCorrupt
		}
		out = append(out, k)
	}
	if err := d.Done(); err != nil {
		return nil, ErrCorrupt
	}
	return out, nil
}

func encodeSubShares(signed [][]byte) []byte {
	var e wire.Enc
	e.U32(uint32(len(signed)))
	for _, b := range signed {
		e.Bytes(b)
	}
	return e.Out()
}

func decodeSubShares(b []byte) ([][]byte, error) {
	d := wire.NewDec(b, maxSubShareFile)
	n := d.U32()
	if n == 0 || n > items.MaxShares {
		return nil, ErrCorrupt
	}
	var out [][]byte
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		b := d.Bytes(items.MaxSignedSubShare)
		if d.Err() == nil && len(b) == 0 {
			return nil, ErrCorrupt // no empty entry (final review, T7 m-4)
		}
		out = append(out, b)
	}
	if err := d.Done(); err != nil {
		return nil, ErrCorrupt
	}
	return out, nil
}

func sortedKeys[V any](m map[[32]byte]V) [][32]byte {
	return slices.SortedFunc(maps.Keys(m), func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
}

// progLocked returns the state of version v of item if epoch is its epoch
// in progress (else nil). s.mu is held.
func (s *Store) progLocked(item [16]byte, v uint64, epoch uint32) *epochState {
	es := s.epochs[epochKey{item, v}]
	if es == nil || es.prog == 0 || es.prog != epoch {
		return nil
	}
	return es
}

// StartEpoch records epoch, with its def, as the epoch in progress of
// version v of item. epoch must be at least NextEpoch (ErrConflict: epoch
// numbers are never reused) and no epoch may be in progress (ErrExists).
// The next-epoch counter is written first, so a crash burns the number
// rather than reusing it.
func (s *Store) StartEpoch(item [16]byte, v uint64, epoch uint32, def []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v == 0 || v > s.items[item] {
		return ErrNotFound
	}
	if len(def) == 0 || len(def) > items.MaxShareDef {
		return fmt.Errorf("store: a def of %d bytes", len(def))
	}
	k := epochKey{item, v}
	es := s.epochs[k]
	if es == nil {
		es = &epochState{next: 1}
	}
	if es.prog != 0 {
		return ErrExists
	}
	if epoch < es.nextEpoch() || epoch == ^uint32(0) {
		return fmt.Errorf("%w: epoch %d is not after the epochs used", ErrConflict, epoch)
	}
	if err := writeAtomic(filepath.Join(s.epochsDir(item, v), "next"), u32File(epoch+1)); err != nil {
		return err
	}
	es.next = epoch + 1
	s.epochs[k] = es
	if err := writeAtomic(filepath.Join(s.epochDir(item, v, epoch), "def"), def); err != nil {
		return err
	}
	es.prog, es.progDef = epoch, slices.Clone(def)
	es.frozen, es.sent, es.posted = nil, make(map[[32]byte]bool), make(map[[32]byte]bool)
	return nil
}

// InProgress returns the epoch in progress of version v of item and its
// def.
func (s *Store) InProgress(item [16]byte, v uint64) (epoch uint32, def []byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.epochs[epochKey{item, v}]
	if es == nil || es.prog == 0 {
		return 0, nil, false
	}
	return es.prog, slices.Clone(es.progDef), true
}

// InProgressEpochs lists every epoch in progress, by item and version.
func (s *Store) InProgressEpochs() []EpochRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []EpochRef
	for k, es := range s.epochs {
		if es.prog != 0 {
			out = append(out, EpochRef{ItemID: k.item, V: k.v, Epoch: es.prog})
		}
	}
	slices.SortFunc(out, func(a, b EpochRef) int {
		if c := bytes.Compare(a.ItemID[:], b.ItemID[:]); c != 0 {
			return c
		}
		return cmp.Compare(a.V, b.V)
	})
	return out
}

// NextEpoch is the lowest epoch number version v of item has never used
// (at least 1).
func (s *Store) NextEpoch(item [16]byte, v uint64) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if es := s.epochs[epochKey{item, v}]; es != nil {
		return es.nextEpoch()
	}
	return 1
}

// PutSubShares stores sender's signed sub-shares for epoch, the epoch in
// progress of version v of item (else ErrNotFound). A second post by the
// same sender is ErrExists unless it is the same bytes (nil); a post after
// the senders are frozen is ErrConflict.
func (s *Store) PutSubShares(item [16]byte, v uint64, epoch uint32, sender [32]byte, signed [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.progLocked(item, v, epoch)
	if es == nil {
		return ErrNotFound
	}
	if len(signed) == 0 || len(signed) > items.MaxShares {
		return fmt.Errorf("store: %d sub-shares", len(signed))
	}
	for _, b := range signed {
		if len(b) == 0 || len(b) > items.MaxSignedSubShare {
			return fmt.Errorf("store: a sub-share of %d bytes", len(b))
		}
	}
	enc := encodeSubShares(signed)
	p := s.subSharePath(item, v, epoch, sender)
	if es.sent[sender] {
		if b, err := readFile(p, maxSubShareFile); err == nil && bytes.Equal(b, enc) {
			return nil
		}
		return ErrExists
	}
	if es.frozen != nil {
		return fmt.Errorf("%w: the senders are frozen", ErrConflict)
	}
	if err := writeAtomic(p, enc); err != nil {
		return err
	}
	es.sent[sender] = true
	return nil
}

// SubShareSenders lists the senders that posted sub-shares for epoch, the
// epoch in progress of version v of item, ascending.
func (s *Store) SubShareSenders(item [16]byte, v uint64, epoch uint32) [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if es := s.progLocked(item, v, epoch); es != nil {
		return sortedKeys(es.sent)
	}
	return nil
}

// FreezeSenders records senders as the frozen senders of epoch, the epoch
// in progress of version v of item: each must have posted its sub-shares
// (ErrNotFound), and they are frozen once (ErrExists).
func (s *Store) FreezeSenders(item [16]byte, v uint64, epoch uint32, senders [][32]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.progLocked(item, v, epoch)
	if es == nil {
		return ErrNotFound
	}
	if es.frozen != nil {
		return ErrExists
	}
	ids := slices.Clone(senders)
	slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	ids = slices.Compact(ids)
	if len(ids) == 0 || len(ids) != len(senders) || len(ids) > items.MaxShares {
		return fmt.Errorf("store: %d senders to freeze (%d distinct)", len(senders), len(ids))
	}
	for _, id := range ids {
		if !es.sent[id] {
			return fmt.Errorf("%w: sender %x has no sub-shares", ErrNotFound, id[:4])
		}
	}
	if err := writeAtomic(filepath.Join(s.epochDir(item, v, epoch), "senders"), encodeKeys(ids)); err != nil {
		return err
	}
	es.frozen = ids
	return nil
}

// Senders returns the frozen senders of epoch of version v of item,
// ascending: those of the epoch in progress (nil until frozen), or the
// sender metadata kept for the current or an older complete epoch
// (P2-17). Any other epoch has none.
func (s *Store) Senders(item [16]byte, v uint64, epoch uint32) [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.epochs[epochKey{item, v}]
	switch {
	case es == nil || epoch == 0:
		return nil
	case epoch == es.prog:
		return slices.Clone(es.frozen)
	case epoch == es.current:
		return slices.Clone(es.curSenders)
	case epoch < es.current:
		if b, err := readFile(filepath.Join(s.epochDir(item, v, epoch), "senders"), maxSmallFile); err == nil {
			if ids, err := decodeKeys(b); err == nil {
				return ids
			}
		}
	}
	return nil
}

// SubSharesFor returns the signed sub-shares addressed to recipient from
// the frozen senders of epoch, the epoch in progress of version v of item,
// in sender order. ErrNotFound if the senders are not frozen.
func (s *Store) SubSharesFor(item [16]byte, v uint64, epoch uint32, recipient [32]byte) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.progLocked(item, v, epoch)
	if es == nil || es.frozen == nil {
		return nil, ErrNotFound
	}
	var out [][]byte
	for _, sender := range es.frozen {
		b, err := readFile(s.subSharePath(item, v, epoch, sender), maxSubShareFile)
		if err != nil {
			return nil, fmt.Errorf("%w: sub-shares of %x: %v", ErrCorrupt, sender[:4], err)
		}
		list, err := decodeSubShares(b)
		if err != nil {
			return nil, fmt.Errorf("%w: sub-shares of %x", ErrCorrupt, sender[:4])
		}
		for _, raw := range list {
			sg, err := wire.UnmarshalSigned(raw)
			if err != nil {
				return nil, fmt.Errorf("%w: a sub-share of %x", ErrCorrupt, sender[:4])
			}
			sub, err := items.UnmarshalSubShare(sg.Body)
			if err != nil {
				return nil, fmt.Errorf("%w: a sub-share of %x", ErrCorrupt, sender[:4])
			}
			if sub.Recipient == recipient {
				out = append(out, raw)
			}
		}
	}
	return out, nil
}

// PutEpochShare stores holder's signed record of epoch, the epoch in
// progress of version v of item (else ErrNotFound). A second record of the
// same holder is ErrExists unless it is the same bytes (nil).
func (s *Store) PutEpochShare(item [16]byte, v uint64, epoch uint32, holder [32]byte, rec []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.progLocked(item, v, epoch)
	if es == nil {
		return ErrNotFound
	}
	if len(rec) == 0 || len(rec) > items.MaxSignedShare {
		return fmt.Errorf("store: a record of %d bytes", len(rec))
	}
	p := s.recordPath(item, v, epoch, holder)
	if es.posted[holder] {
		if b, err := readFile(p, maxSmallFile); err == nil && bytes.Equal(b, rec) {
			return nil
		}
		return ErrExists
	}
	if err := writeAtomic(p, rec); err != nil {
		return err
	}
	es.posted[holder] = true
	return nil
}

// EpochHolders lists the holders that posted their record of epoch, the
// epoch in progress of version v of item, ascending.
func (s *Store) EpochHolders(item [16]byte, v uint64, epoch uint32) [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if es := s.progLocked(item, v, epoch); es != nil {
		return sortedKeys(es.posted)
	}
	return nil
}

// CompleteEpoch makes epoch, the epoch in progress of version v of item
// (else ErrNotFound), its current complete epoch. It writes the current
// pointer first, in one atomic step; then it deletes the epoch's
// sub-shares, every older epoch's records and the epoch-0 records stored
// with the version. It keeps the epoch's def, records and sender
// metadata, and every older epoch's def and senders. A cleanup error leaves the epoch complete; calling
// CompleteEpoch again for the current epoch (or reopening the store)
// finishes the cleanup.
func (s *Store) CompleteEpoch(item [16]byte, v uint64, epoch uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := epochKey{item, v}
	es := s.epochs[k]
	if es != nil && epoch > 0 && es.current == epoch && es.prog != epoch {
		return s.cleanEpochsLocked(k, es)
	}
	if s.progLocked(item, v, epoch) == nil {
		return ErrNotFound
	}
	if err := writeAtomic(filepath.Join(s.epochsDir(item, v), "current"), u32File(epoch)); err != nil {
		return err
	}
	es.current, es.curDef, es.curSenders = epoch, es.progDef, es.frozen
	es.prog, es.progDef, es.frozen, es.sent, es.posted = 0, nil, nil, nil, nil
	return s.cleanEpochsLocked(k, es)
}

// AbandonEpoch deletes epoch, the epoch in progress of version v of item
// (else ErrNotFound), with its def, sub-shares and records. Its number is
// not reused.
func (s *Store) AbandonEpoch(item [16]byte, v uint64, epoch uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	es := s.progLocked(item, v, epoch)
	if es == nil {
		return ErrNotFound
	}
	if err := removeDir(s.epochDir(item, v, epoch)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	es.prog, es.progDef, es.frozen, es.sent, es.posted = 0, nil, nil, nil, nil
	return nil
}

// cleanEpochsLocked removes what no epoch needs: the current epoch's
// sub-shares; below current, every file of an epoch but its def and
// senders (a directory without a def, from a start that crashed, goes
// whole); above current, every epoch directory but the in-progress one;
// and, once a later epoch is complete, the epoch-0 records in the version
// file (P2-6: old epochs' shares stop being offered). s.mu is held.
func (s *Store) cleanEpochsLocked(k epochKey, es *epochState) error {
	dir := s.epochsDir(k.item, k.v)
	ns, err := names(dir)
	if err != nil {
		return err
	}
	for _, n := range ns {
		rest, ok := strings.CutPrefix(n, "e-")
		if !ok {
			continue
		}
		e, ok := parseNum(rest)
		if ok && e == uint64(es.current) && es.current > 0 {
			sub, err := names(filepath.Join(dir, n))
			if err != nil {
				return err
			}
			removed := false
			for _, f := range sub {
				if strings.HasPrefix(f, "s-") {
					if err := os.Remove(filepath.Join(dir, n, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
						return err
					}
					removed = true
				}
			}
			if removed {
				if err := fsx.SyncDir(filepath.Join(dir, n)); err != nil {
					return err
				}
			}
			continue
		}
		if ok && es.prog != 0 && e == uint64(es.prog) {
			continue
		}
		if ok && e < uint64(es.current) {
			kept, err := keepDefOnly(filepath.Join(dir, n))
			if err != nil {
				return err
			}
			if kept {
				continue // the other epochs still need their cleanup
			}
		}
		if err := removeDir(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	if es.current == 0 {
		return nil
	}
	return s.dropEpoch0SharesLocked(k.item, k.v)
}

// keepDefOnly removes every file of the older epoch directory ed but its
// def and senders, and reports whether it has a def (false: nothing kept,
// the caller removes the directory).
func keepDefOnly(ed string) (bool, error) {
	fs, err := names(ed)
	if err != nil || !slices.Contains(fs, "def") {
		return false, err
	}
	removed := false
	for _, f := range fs {
		if f == "def" || f == "senders" {
			continue
		}
		if err := os.Remove(filepath.Join(ed, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return true, err
		}
		removed = true
	}
	if removed {
		return true, fsx.SyncDir(ed)
	}
	return true, nil
}

// EpochDef returns the def of epoch of version v of item if epoch is
// complete: the current one or an older one whose def is kept (epoch 0:
// the def stored with the version). An epoch in progress, an abandoned or
// a future one is ErrNotFound.
func (s *Store) EpochDef(item [16]byte, v uint64, epoch uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v == 0 || v > s.items[item] {
		return nil, ErrNotFound
	}
	cur := uint32(0)
	es := s.epochs[epochKey{item, v}]
	if es != nil {
		cur = es.current
	}
	switch {
	case epoch > cur:
		return nil, ErrNotFound
	case epoch == 0:
		ver, _, err := s.readVersionLocked(item, v)
		if err != nil {
			return nil, err
		}
		return ver.Def, nil
	case epoch == cur:
		return slices.Clone(es.curDef), nil
	}
	return readFile(filepath.Join(s.epochDir(item, v, epoch), "def"), maxSmallFile)
}

// dropEpoch0SharesLocked rewrites the version file of version v of item
// without its epoch-0 records, in one atomic step (the signed version,
// sealed W and the epoch-0 def are kept byte for byte). s.mu is held.
func (s *Store) dropEpoch0SharesLocked(item [16]byte, v uint64) error {
	ver, sw, err := s.readVersionLocked(item, v)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(ver.Shares) == 0 {
		return nil
	}
	ver.Shares = nil
	return writeAtomic(s.versionPath(item, v), encodeVersionFile(ver, sw))
}

// indexEpochs rebuilds the epoch index (Open) and finishes any cleanup a
// crash interrupted.
func (s *Store) indexEpochs() error {
	return s.eachHexDir("epochs", 16, func(id []byte, dir string) error {
		vs, err := names(dir)
		if err != nil {
			return err
		}
		for _, n := range vs {
			v, ok := parseNum(n)
			if !ok || v == 0 {
				return fmt.Errorf("%w: unexpected entry %s in %s", ErrCorrupt, n, dir)
			}
			if err := s.indexEpoch(epochKey{[16]byte(id), v}, filepath.Join(dir, n)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) indexEpoch(k epochKey, dir string) error {
	es := &epochState{next: 1}
	if n, err := readU32File(filepath.Join(dir, "next")); err == nil {
		es.next = n
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if n, err := readU32File(filepath.Join(dir, "current")); err == nil {
		es.current = n
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	ns, err := names(dir)
	if err != nil {
		return err
	}
	for _, n := range ns {
		rest, ok := strings.CutPrefix(n, "e-")
		if !ok {
			continue
		}
		e, ok := parseNum(rest)
		if !ok || e == 0 || e >= uint64(^uint32(0)) {
			return fmt.Errorf("%w: unexpected entry %s in %s", ErrCorrupt, n, dir)
		}
		es.next = max(es.next, uint32(e)+1)
		if uint32(e) <= es.current || uint32(e) < es.prog {
			continue
		}
		// The epoch in progress is the highest one above current that has
		// its def; cleanEpochsLocked removes the others.
		if _, err := os.Stat(filepath.Join(dir, n, "def")); err == nil {
			es.prog = uint32(e)
		}
	}
	if es.current > 0 {
		ed := filepath.Join(dir, "e-"+num(uint64(es.current)))
		if es.curDef, err = readFile(filepath.Join(ed, "def"), maxSmallFile); err != nil {
			return fmt.Errorf("%w: def of the current epoch %d in %s: %v", ErrCorrupt, es.current, dir, err)
		}
		b, err := readFile(filepath.Join(ed, "senders"), maxSmallFile)
		if err == nil {
			es.curSenders, err = decodeKeys(b)
		}
		if err != nil {
			return fmt.Errorf("%w: senders of the current epoch %d in %s", ErrCorrupt, es.current, dir)
		}
	}
	if es.prog != 0 {
		ed := filepath.Join(dir, "e-"+num(uint64(es.prog)))
		if es.progDef, err = readFile(filepath.Join(ed, "def"), maxSmallFile); err != nil {
			return fmt.Errorf("%w: def of epoch %d in %s: %v", ErrCorrupt, es.prog, dir, err)
		}
		if b, err := readFile(filepath.Join(ed, "senders"), maxSmallFile); err == nil {
			if es.frozen, err = decodeKeys(b); err != nil {
				return fmt.Errorf("%w: senders of epoch %d in %s", ErrCorrupt, es.prog, dir)
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		es.sent, es.posted = make(map[[32]byte]bool), make(map[[32]byte]bool)
		fs, err := names(ed)
		if err != nil {
			return err
		}
		for _, f := range fs {
			for prefix, set := range map[string]map[[32]byte]bool{"s-": es.sent, "r-": es.posted} {
				if h, ok := strings.CutPrefix(f, prefix); ok {
					id, err := hex.DecodeString(h)
					if err != nil || len(id) != 32 {
						return fmt.Errorf("%w: unexpected file %s in %s", ErrCorrupt, f, ed)
					}
					set[[32]byte(id)] = true
				}
			}
		}
	}
	s.epochs[k] = es
	return s.cleanEpochsLocked(k, es)
}
