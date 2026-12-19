package store

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	fsx "coffer/internal/store"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// ---- group keys, wraps and re-wraps (plan 3, P3-13) ----
//
// A group's keys live under groups/<group id>/<rekey>/: "key" (the attempt
// at that rekey: its signed groupkey.Key and bookkeeping), "complete" (the
// attempt finished: written last) and "w-NNNNNN", one file per uploaded
// batch of wraps, written once and never rewritten (so a crash leaves a
// batch whole or absent). The re-wraps of a grant to a group live in the
// grant's directory, grants/<id>/rw-<rekey>, one file per rekey, written
// once. Completing a rekey writes "complete" and then drops every older
// rekey's directory and re-wraps; Open finishes that after a crash, and
// removes a re-wrap whose rekey has no key, or is older than the latest
// complete one. The store checks no rules (the server does): it keeps one
// attempt per rekey, the first wrap per member and one re-wrap file per
// grant and rekey. It keeps no clock: the server decides when an attempt
// is too old and abandons it.

// Caps on what the store reads back.
const (
	// maxGroupKeyFile: the rekey, key hash, signed key, generator and
	// start time.
	maxGroupKeyFile = 4 + 32 + 4 + groupkey.MaxSignedKey + 32 + 8
	// maxWrapBatchFile: the count and, per wrap, the member and the
	// signed wrap.
	maxWrapBatchFile = 4 + proto.MaxWrapBatch*(32+4+groupkey.MaxSignedWrap)
	// maxRewrapFile: the count and the signed re-wraps of one grant.
	maxRewrapFile = 4 + items.MaxShares*(4+items.MaxSignedRewrap)
)

// GroupKeyRec is one attempt at a group's key, or a complete key. KeyHash
// is the groupkey hash of the signed key, Generator the member that made
// it, Started when the attempt was stored (Unix seconds, the server's
// clock), Complete whether the re-key finished.
type GroupKeyRec struct {
	Rekey     uint32
	KeyHash   [32]byte
	Signed    []byte
	Generator [32]byte
	Started   int64
	Complete  bool
}

// GroupKeyRef is a stored attempt with its group.
type GroupKeyRef struct {
	Group [16]byte
	Rec   GroupKeyRec
}

// groupKeyState is the in-memory index of one rekey of a group.
type groupKeyState struct {
	rec   GroupKeyRec
	wraps map[[32]byte]wrapLoc // member -> where its wrap is stored
	next  int                  // lowest unused batch number
}

// wrapLoc is where a member's signed wrap lies: batch file number, and the
// offset and length of the wrap bytes in it, so GroupWrap reads only them.
type wrapLoc struct {
	batch    int
	off, len int
}

type groupState struct{ keys map[uint32]*groupKeyState }

func (s *Store) groupDir(g [16]byte) string {
	return filepath.Join(s.dir, "groups", hex.EncodeToString(g[:]))
}

func (s *Store) rekeyDir(g [16]byte, rekey uint32) string {
	return filepath.Join(s.groupDir(g), num(uint64(rekey)))
}

func (s *Store) batchPath(g [16]byte, rekey uint32, n int) string {
	return filepath.Join(s.rekeyDir(g, rekey), fmt.Sprintf("w-%06d", n))
}

func (s *Store) rewrapPath(grant [16]byte, rekey uint32) string {
	return filepath.Join(s.grantDir(grant), "rw-"+num(uint64(rekey)))
}

func encodeGroupKey(rec GroupKeyRec) []byte {
	var e wire.Enc
	e.U32(rec.Rekey)
	e.Fixed(rec.KeyHash[:])
	e.Bytes(rec.Signed)
	e.Fixed(rec.Generator[:])
	e.U64(uint64(rec.Started))
	return e.Out()
}

func decodeGroupKey(b []byte) (GroupKeyRec, error) {
	d := wire.NewDec(b, maxGroupKeyFile)
	var r GroupKeyRec
	r.Rekey = d.U32()
	copy(r.KeyHash[:], d.Fixed(32))
	r.Signed = d.Bytes(groupkey.MaxSignedKey)
	copy(r.Generator[:], d.Fixed(32))
	r.Started = int64(d.U64())
	if err := d.Done(); err != nil {
		return GroupKeyRec{}, err
	}
	if len(r.Signed) == 0 {
		return GroupKeyRec{}, wire.ErrTruncated
	}
	return r, nil
}

// encodeWrapBatch encodes wraps, ordered by member id.
func encodeWrapBatch(wraps map[[32]byte][]byte) []byte {
	var e wire.Enc
	e.U32(uint32(len(wraps)))
	for _, m := range sortedKeys(wraps) {
		e.Fixed(m[:])
		e.Bytes(wraps[m])
	}
	return e.Out()
}

// wrapLocs is where encodeWrapBatch puts each member's wrap.
func wrapLocs(batch int, wraps map[[32]byte][]byte) map[[32]byte]wrapLoc {
	out := make(map[[32]byte]wrapLoc, len(wraps))
	off := 4
	for _, m := range sortedKeys(wraps) {
		off += 32 + 4
		out[m] = wrapLoc{batch: batch, off: off, len: len(wraps[m])}
		off += len(wraps[m])
	}
	return out
}

// decodeWrapBatch reads batch file number batch: 1 to MaxWrapBatch
// members, strictly ascending, each with a non-empty wrap; it returns where
// each wrap lies.
func decodeWrapBatch(batch int, b []byte) (members [][32]byte, locs []wrapLoc, err error) {
	d := wire.NewDec(b, maxWrapBatchFile)
	n := d.U32()
	if n == 0 || n > proto.MaxWrapBatch {
		return nil, nil, ErrCorrupt
	}
	off := 4
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		var m [32]byte
		copy(m[:], d.Fixed(32))
		w := d.Bytes(groupkey.MaxSignedWrap)
		if d.Err() == nil && (len(w) == 0 || (i > 0 && bytes.Compare(members[i-1][:], m[:]) >= 0)) {
			return nil, nil, ErrCorrupt
		}
		members = append(members, m)
		locs = append(locs, wrapLoc{batch: batch, off: off + 32 + 4, len: len(w)})
		off += 32 + 4 + len(w)
	}
	if err := d.Done(); err != nil {
		return nil, nil, ErrCorrupt
	}
	return members, locs, nil
}

func encodeRewraps(signed [][]byte) []byte {
	var e wire.Enc
	e.U32(uint32(len(signed)))
	for _, b := range signed {
		e.Bytes(b)
	}
	return e.Out()
}

func decodeRewraps(b []byte) ([][]byte, error) {
	d := wire.NewDec(b, maxRewrapFile)
	n := d.U32()
	if n == 0 || n > items.MaxShares {
		return nil, ErrCorrupt
	}
	var out [][]byte
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		w := d.Bytes(items.MaxSignedRewrap)
		if d.Err() == nil && len(w) == 0 {
			return nil, ErrCorrupt
		}
		out = append(out, w)
	}
	if err := d.Done(); err != nil {
		return nil, ErrCorrupt
	}
	return out, nil
}

// latestComplete is the highest complete rekey of g.
func (gs *groupState) latestComplete() (uint32, bool) {
	var best uint32
	ok := false
	for r, k := range gs.keys {
		if k.rec.Complete && (!ok || r > best) {
			best, ok = r, true
		}
	}
	return best, ok
}

// indexGroups loads the group keys and wraps (Open), finishes an
// interrupted completion, and removes the re-wraps no key backs.
func (s *Store) indexGroups() error {
	err := s.eachHexDir("groups", 16, func(id []byte, dir string) error {
		g := [16]byte(id)
		ns, err := names(dir)
		if err != nil {
			return err
		}
		gs := &groupState{keys: make(map[uint32]*groupKeyState)}
		for _, n := range ns {
			rk, ok := parseNum(n)
			if !ok || rk >= uint64(proto.LatestRekey) {
				return fmt.Errorf("%w: unexpected entry %s in group %x", ErrCorrupt, n, id)
			}
			k, err := s.loadRekey(g, uint32(rk), filepath.Join(dir, n))
			if err != nil {
				return err
			}
			if k == nil { // the attempt never stored its key: nothing
				if err := removeDir(filepath.Join(dir, n)); err != nil {
					return err
				}
				continue
			}
			gs.keys[uint32(rk)] = k
		}
		if latest, ok := gs.latestComplete(); ok { // finish a completion
			for r := range gs.keys {
				if r < latest {
					if err := removeDir(s.rekeyDir(g, r)); err != nil {
						return err
					}
					delete(gs.keys, r)
				}
			}
		}
		if len(gs.keys) == 0 {
			return removeDir(dir)
		}
		s.groups[g] = gs
		return nil
	})
	if err != nil {
		return err
	}
	for id, m := range s.grants {
		if m.group == ([16]byte{}) {
			continue
		}
		if err := s.pruneRewrapsLocked(id, func(r uint32) bool { return s.groupKeyLocked(m.group, r) != nil }); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) groupKeyLocked(g [16]byte, rekey uint32) *groupKeyState {
	if gs := s.groups[g]; gs != nil {
		return gs.keys[rekey]
	}
	return nil
}

// loadRekey reads one rekey directory; nil without a key file.
func (s *Store) loadRekey(g [16]byte, rekey uint32, dir string) (*groupKeyState, error) {
	b, err := readFile(filepath.Join(dir, "key"), maxGroupKeyFile)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: group %x rekey %d: %v", ErrCorrupt, g, rekey, err)
	}
	rec, err := decodeGroupKey(b)
	if err != nil || rec.Rekey != rekey {
		return nil, fmt.Errorf("%w: group %x rekey %d key", ErrCorrupt, g, rekey)
	}
	if _, err := os.Stat(filepath.Join(dir, "complete")); err == nil {
		rec.Complete = true
	}
	k := &groupKeyState{rec: rec, wraps: make(map[[32]byte]wrapLoc)}
	ns, err := names(dir)
	if err != nil {
		return nil, err
	}
	var batches []int
	for _, n := range ns {
		if n == "key" || n == "complete" {
			continue
		}
		rest, ok := strings.CutPrefix(n, "w-")
		if !ok {
			return nil, fmt.Errorf("%w: unexpected file %s in group %x", ErrCorrupt, n, g)
		}
		i, err := strconv.Atoi(rest)
		if err != nil || i < 0 || fmt.Sprintf("%06d", i) != rest {
			return nil, fmt.Errorf("%w: unexpected file %s in group %x", ErrCorrupt, n, g)
		}
		batches = append(batches, i)
	}
	slices.Sort(batches)
	for _, i := range batches {
		bb, err := readFile(s.batchPath(g, rekey, i), maxWrapBatchFile)
		if err != nil {
			return nil, fmt.Errorf("%w: group %x wrap batch %d: %v", ErrCorrupt, g, i, err)
		}
		members, locs, err := decodeWrapBatch(i, bb)
		if err != nil {
			return nil, fmt.Errorf("%w: group %x wrap batch %d", ErrCorrupt, g, i)
		}
		for j, m := range members {
			if _, dup := k.wraps[m]; !dup { // the first wrap per member wins
				k.wraps[m] = locs[j]
			}
		}
		k.next = i + 1
	}
	return k, nil
}

// pruneRewrapsLocked removes grant id's re-wrap files whose rekey keep
// refuses, and rebuilds the grant's re-wrap index from the files kept. On
// an error the old index entries of every file not proven removed stay in
// it (the scan may have stopped early), so a filesystem error never makes
// a stored re-wrap look absent.
func (s *Store) pruneRewrapsLocked(id [16]byte, keep func(rekey uint32) bool) (err error) {
	dir := s.grantDir(id)
	ns, err := names(dir)
	if err != nil {
		return err
	}
	idx := make(map[uint32]bool)
	gone := make(map[uint32]bool)
	if m := s.grants[id]; m != nil {
		old := m.rewraps
		defer func() {
			if err != nil {
				for r := range old {
					if !gone[r] {
						idx[r] = true
					}
				}
			}
			m.rewraps = idx
		}()
	}
	removed := false
	for _, n := range ns {
		rest, ok := strings.CutPrefix(n, "rw-")
		if !ok {
			continue
		}
		r, ok := parseNum(rest)
		if !ok || r > uint64(^uint32(0)) {
			return fmt.Errorf("%w: unexpected file %s in grant %x", ErrCorrupt, n, id)
		}
		if !keep(uint32(r)) {
			if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
				idx[uint32(r)] = true // still there
				return err
			}
			gone[uint32(r)] = true
			removed = true
			continue
		}
		idx[uint32(r)] = true
	}
	if removed {
		return fsx.SyncDir(dir)
	}
	return nil
}

// pruneGroupRewrapsLocked prunes the re-wraps of every grant to group g.
func (s *Store) pruneGroupRewrapsLocked(g [16]byte, keep func(rekey uint32) bool) error {
	for id, m := range s.grants {
		if m.group == g {
			if err := s.pruneRewrapsLocked(id, keep); err != nil {
				return err
			}
		}
	}
	return nil
}

// PutGroupKey stores rec (Complete is ignored: a new key is an attempt) as
// group's attempt at rec.Rekey. It returns ErrExists if an attempt, or a
// complete key, is stored at that rekey (abandon it first), and ErrConflict
// for a rekey below the group's latest complete one.
func (s *Store) PutGroupKey(group [16]byte, rec GroupKeyRec) error {
	if len(rec.Signed) == 0 || len(rec.Signed) > groupkey.MaxSignedKey {
		return fmt.Errorf("store: a group key of %d bytes", len(rec.Signed))
	}
	if rec.Rekey == proto.LatestRekey {
		return fmt.Errorf("store: rekey %d is reserved", rec.Rekey)
	}
	rec.Complete = false
	rec.Signed = bytes.Clone(rec.Signed)
	s.mu.Lock()
	defer s.mu.Unlock()
	gs := s.groups[group]
	if gs != nil {
		if gs.keys[rec.Rekey] != nil {
			return ErrExists
		}
		if latest, ok := gs.latestComplete(); ok && rec.Rekey < latest {
			return fmt.Errorf("%w: rekey %d is below the complete rekey %d", ErrConflict, rec.Rekey, latest)
		}
	}
	// A write that failed after the rename left the key in place: index
	// it, so a retry meets ErrExists and never overwrites it.
	renamed, werr := writeAtomicR(filepath.Join(s.rekeyDir(group, rec.Rekey), "key"), encodeGroupKey(rec))
	if werr != nil && !renamed {
		return werr
	}
	if gs == nil {
		gs = &groupState{keys: make(map[uint32]*groupKeyState)}
		s.groups[group] = gs
	}
	gs.keys[rec.Rekey] = &groupKeyState{rec: rec, wraps: make(map[[32]byte]wrapLoc)}
	return werr
}

// GroupKey returns the key stored at rekey (ErrNotFound if none).
func (s *Store) GroupKey(group [16]byte, rekey uint32) (GroupKeyRec, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.groupKeyLocked(group, rekey)
	if k == nil {
		return GroupKeyRec{}, ErrNotFound
	}
	return cloneRec(k.rec), nil
}

func cloneRec(r GroupKeyRec) GroupKeyRec {
	r.Signed = bytes.Clone(r.Signed)
	return r
}

// LatestGroupKey returns the group's latest complete key (ErrNotFound if
// none).
func (s *Store) LatestGroupKey(group [16]byte) (GroupKeyRec, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gs := s.groups[group]; gs != nil {
		if r, ok := gs.latestComplete(); ok {
			return cloneRec(gs.keys[r].rec), nil
		}
	}
	return GroupKeyRec{}, ErrNotFound
}

// PutGroupWraps stores the signed wraps of members (at most MaxWrapBatch)
// for the key at rekey, which must be stored (ErrNotFound) with key hash
// keyHash (ErrConflict). A member that has a wrap already keeps it: the
// first wrap wins, and added counts the wraps taken. The new wraps are one
// atomic file (P3-13): after a crash all of them are stored or none. A
// write that failed after its rename left the batch in place and indexed
// it, so added can be non-zero together with a non-nil error.
func (s *Store) PutGroupWraps(group [16]byte, rekey uint32, keyHash [32]byte, wraps map[[32]byte][]byte) (added int, err error) {
	if len(wraps) > proto.MaxWrapBatch {
		return 0, fmt.Errorf("store: %d wraps in a batch", len(wraps))
	}
	for _, w := range wraps {
		if len(w) == 0 || len(w) > groupkey.MaxSignedWrap {
			return 0, fmt.Errorf("store: a wrap of %d bytes", len(w))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.groupKeyLocked(group, rekey)
	if k == nil {
		return 0, ErrNotFound
	}
	if k.rec.KeyHash != keyHash {
		return 0, fmt.Errorf("%w: the key at rekey %d is not the one wrapped", ErrConflict, rekey)
	}
	fresh := make(map[[32]byte][]byte)
	for m, w := range wraps {
		if _, have := k.wraps[m]; !have {
			fresh[m] = w
		}
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	// A batch file is never overwritten: one that failed after the rename
	// is in place, so it is indexed and the next batch gets a new number.
	renamed, werr := writeAtomicR(s.batchPath(group, rekey, k.next), encodeWrapBatch(fresh))
	if werr != nil && !renamed {
		return 0, werr
	}
	for m, loc := range wrapLocs(k.next, fresh) {
		k.wraps[m] = loc
	}
	k.next++
	if werr != nil {
		return len(fresh), werr
	}
	return len(fresh), nil
}

// GroupWrap returns member's signed wrap of the key at rekey (ErrNotFound
// if none). It reads only that wrap's bytes from its batch file.
func (s *Store) GroupWrap(group [16]byte, rekey uint32, member [32]byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.groupKeyLocked(group, rekey)
	if k == nil {
		return nil, ErrNotFound
	}
	loc, ok := k.wraps[member]
	if !ok {
		return nil, ErrNotFound
	}
	f, err := fsx.OpenRegular(s.batchPath(group, rekey, loc.batch))
	if err != nil {
		return nil, fmt.Errorf("%w: group %x wrap batch %d: %v", ErrCorrupt, group, loc.batch, err)
	}
	defer f.Close()
	// Read the entry's member id and length prefix with the wrap, and check
	// them against the index: a batch file changed in place is corrupt.
	buf := make([]byte, 32+4+loc.len)
	if _, err := f.ReadAt(buf, int64(loc.off-36)); err != nil {
		return nil, fmt.Errorf("%w: group %x wrap batch %d: %v", ErrCorrupt, group, loc.batch, err)
	}
	if !bytes.Equal(buf[:32], member[:]) || int(binary.BigEndian.Uint32(buf[32:36])) != loc.len {
		return nil, fmt.Errorf("%w: group %x wrap batch %d does not hold the indexed wrap", ErrCorrupt, group, loc.batch)
	}
	return buf[36:], nil
}

// GroupWrapCount is how many members have a wrap of the key at rekey.
func (s *Store) GroupWrapCount(group [16]byte, rekey uint32) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := s.groupKeyLocked(group, rekey); k != nil {
		return len(k.wraps)
	}
	return 0
}

// HasGroupWrap reports whether member has a wrap of the key at rekey.
func (s *Store) HasGroupWrap(group [16]byte, rekey uint32, member [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := s.groupKeyLocked(group, rekey); k != nil {
		_, ok := k.wraps[member]
		return ok
	}
	return false
}

// GroupWrapped returns a copy of the set of members that have a wrap of the
// key at rekey: O(members) per call, so a caller that needs one member or a
// count uses HasGroupWrap or GroupWrapCount.
func (s *Store) GroupWrapped(group [16]byte, rekey uint32) map[[32]byte]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[[32]byte]bool)
	if k := s.groupKeyLocked(group, rekey); k != nil {
		for m := range k.wraps {
			out[m] = true
		}
	}
	return out
}

// PutRewraps stores the signed re-wraps of grant at the group key of
// rekey: the grant must be a stored grant to a group (ErrNotFound), the key
// at rekey must be stored (ErrNotFound), and a second write is ErrExists.
func (s *Store) PutRewraps(grant [16]byte, rekey uint32, signed [][]byte) error {
	if len(signed) == 0 || len(signed) > items.MaxShares {
		return fmt.Errorf("store: %d re-wraps", len(signed))
	}
	for _, b := range signed {
		if len(b) == 0 || len(b) > items.MaxSignedRewrap {
			return fmt.Errorf("store: a re-wrap of %d bytes", len(b))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[grant]
	if !ok || m.group == ([16]byte{}) || s.groupKeyLocked(m.group, rekey) == nil {
		return ErrNotFound
	}
	p := s.rewrapPath(grant, rekey)
	if m.rewraps == nil {
		m.rewraps = make(map[uint32]bool)
	}
	if _, err := os.Lstat(p); err == nil {
		m.rewraps[rekey] = true // a write that failed after its rename
		return ErrExists
	}
	renamed, err := writeAtomicR(p, encodeRewraps(signed))
	if renamed {
		m.rewraps[rekey] = true
	}
	return err
}

// HasRewraps reports whether grant has re-wraps stored at rekey. It reads
// the in-memory index, never the file, so a check over many grants costs no
// I/O.
func (s *Store) HasRewraps(grant [16]byte, rekey uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.grants[grant]
	return ok && m.rewraps[rekey]
}

// Rewraps returns the signed re-wraps of grant at rekey (ErrNotFound if
// none).
func (s *Store) Rewraps(grant [16]byte, rekey uint32) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.grants[grant]; !ok {
		return nil, ErrNotFound
	}
	b, err := readFile(s.rewrapPath(grant, rekey), maxRewrapFile)
	if err != nil {
		return nil, err
	}
	out, err := decodeRewraps(b)
	if err != nil {
		return nil, fmt.Errorf("%w: grant %x re-wraps at rekey %d", ErrCorrupt, grant, rekey)
	}
	return out, nil
}

// CompleteGroupKey marks the key at rekey complete and drops the older
// rekeys' keys, wraps and re-wraps. It is ErrNotFound for a rekey with no
// key and ErrConflict below the latest complete rekey; completing a
// complete key is a no-op.
func (s *Store) CompleteGroupKey(group [16]byte, rekey uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.groupKeyLocked(group, rekey)
	if k == nil {
		return ErrNotFound
	}
	gs := s.groups[group]
	if latest, ok := gs.latestComplete(); ok && rekey < latest {
		return fmt.Errorf("%w: rekey %d is below the complete rekey %d", ErrConflict, rekey, latest)
	}
	if !k.rec.Complete {
		// A failure after the rename left the mark in place: take it.
		renamed, err := writeAtomicR(filepath.Join(s.rekeyDir(group, rekey), "complete"), []byte{1})
		if err != nil && !renamed {
			return err
		}
		k.rec.Complete = true
		if err != nil {
			return err
		}
	}
	for r := range gs.keys {
		if r < rekey {
			if err := removeDir(s.rekeyDir(group, r)); err != nil {
				return err
			}
			delete(gs.keys, r)
		}
	}
	return s.pruneGroupRewrapsLocked(group, func(r uint32) bool { return r >= rekey })
}

// AbandonGroupKey drops the attempt at rekey with its wraps and re-wraps,
// so a new attempt can be stored there. It is ErrNotFound for a rekey with
// no key and ErrConflict for a complete one.
func (s *Store) AbandonGroupKey(group [16]byte, rekey uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.groupKeyLocked(group, rekey)
	if k == nil {
		return ErrNotFound
	}
	if k.rec.Complete {
		return fmt.Errorf("%w: rekey %d is complete", ErrConflict, rekey)
	}
	// The re-wraps first: a crash between the two steps leaves the attempt
	// without them, never re-wraps with no attempt to explain them.
	if err := s.pruneGroupRewrapsLocked(group, func(r uint32) bool { return r != rekey }); err != nil {
		return err
	}
	if err := removeDir(s.rekeyDir(group, rekey)); err != nil {
		return err
	}
	gs := s.groups[group]
	delete(gs.keys, rekey)
	if len(gs.keys) == 0 {
		delete(s.groups, group)
		_ = os.Remove(s.groupDir(group)) // empty; Open removes it otherwise
	}
	return nil
}

// DropGroup drops the group's keys, wraps and re-wraps, never a grant (the
// server drops grants itself, PF3-5). A group with nothing stored is not an
// error.
func (s *Store) DropGroup(group [16]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Lstat(s.groupDir(group)); err == nil {
		if err := removeDir(s.groupDir(group)); err != nil {
			return err
		}
	}
	delete(s.groups, group)
	return s.pruneGroupRewrapsLocked(group, func(uint32) bool { return false })
}

// GroupKeys lists every stored attempt and complete key, by group and
// rekey.
func (s *Store) GroupKeys() []GroupKeyRef {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []GroupKeyRef
	for g, gs := range s.groups {
		for _, k := range gs.keys {
			out = append(out, GroupKeyRef{Group: g, Rec: cloneRec(k.rec)})
		}
	}
	slices.SortFunc(out, func(a, b GroupKeyRef) int {
		if c := bytes.Compare(a.Group[:], b.Group[:]); c != 0 {
			return c
		}
		return cmp.Compare(a.Rec.Rekey, b.Rec.Rekey)
	})
	return out
}

// GroupGrants returns the metadata of the complete grants to group (no
// approvals; Count set), ascending by id. It costs the group's own
// complete grants (groupDone), not every grant stored.
func (s *Store) GroupGrants(group [16]byte) []Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Grant
	for id := range s.groupDone[group] {
		out = append(out, s.grants[id].grant(id))
	}
	slices.SortFunc(out, func(a, b Grant) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return out
}

// GroupGrantsIn returns the metadata of the complete grants (revoked ones
// included) to any group in groups whose id is above after, ascending by
// id: one pass over those groups' complete grants (groupDone), and a sort
// of the ones it keeps.
func (s *Store) GroupGrantsIn(groups map[[16]byte]bool, after [16]byte) []Grant {
	if len(groups) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Grant
	for g, in := range groups {
		if !in || g == ([16]byte{}) {
			continue
		}
		for id := range s.groupDone[g] {
			if bytes.Compare(id[:], after[:]) > 0 {
				out = append(out, s.grants[id].grant(id))
			}
		}
	}
	slices.SortFunc(out, func(a, b Grant) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	return out
}
