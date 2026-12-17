package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/proto"
)

func (s *Store) chainPath(i uint64) string { return filepath.Join(s.dir, "chain", num(i)) }

// indexChain reads chain/ in index order, refusing a gap and any record that
// no longer decodes (ErrCorrupt; nothing is skipped).
func (s *Store) indexChain() error {
	n, err := countSeq(filepath.Join(s.dir, "chain"), "")
	if err != nil {
		return err
	}
	leaves := make([][32]byte, 0, n)
	for i := uint64(0); i < n; i++ {
		b, err := readFile(s.chainPath(i), chain.MaxRecord)
		if err != nil {
			return fmt.Errorf("%w: chain record %d: %v", ErrCorrupt, i, err)
		}
		if _, err := chain.Unmarshal(b); err != nil {
			return fmt.Errorf("%w: chain record %d: %v", ErrCorrupt, i, err)
		}
		leaves = append(leaves, chain.LeafHash(b))
	}
	s.chainLeaves = leaves
	return nil
}

// checkChainHead (F12) refuses a chain that no longer gives the stored
// published head's chain root: fewer records than a reference's size, or
// another root over its first Size records (a record rewritten on disk
// that still decodes). Open fails with ErrCorrupt before any witness can
// see the changed chain and raise its permanent alarm. The store holds one
// chain (P6-2), so every reference in the head is checked against it; with
// no published head there is nothing to check. Records past a reference's
// size are not checked.
func (s *Store) checkChainHead() error {
	h, err := s.Head()
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, r := range h.Head.Chains {
		if r.Size > uint64(len(s.chainLeaves)) {
			return fmt.Errorf("%w: the chain has %d records, the published head covers %d", ErrCorrupt, len(s.chainLeaves), r.Size)
		}
		if merkle.Root(s.chainLeaves[:r.Size]) != r.Root {
			return fmt.Errorf("%w: the chain's first %d records do not give the published head's chain root", ErrCorrupt, r.Size)
		}
	}
	return nil
}

// AppendChain stores an encoded chain record as the next one and returns its
// index. A record that does not decode is refused, so no append can make the
// next Open fail.
func (s *Store) AppendChain(rec []byte) (uint64, error) {
	if _, err := chain.Unmarshal(rec); err != nil {
		return 0, fmt.Errorf("store: chain record: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i := uint64(len(s.chainLeaves))
	if err := writeAtomic(s.chainPath(i), rec); err != nil {
		return 0, err
	}
	s.chainLeaves = append(s.chainLeaves, chain.LeafHash(rec))
	return i, nil
}

// ChainLen is the number of chain records.
func (s *Store) ChainLen() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.chainLeaves))
}

// ChainRecord returns the encoded record i (ErrNotFound past the end).
func (s *Store) ChainRecord(i uint64) ([]byte, error) {
	if i >= s.ChainLen() {
		return nil, ErrNotFound
	}
	b, err := readFile(s.chainPath(i), chain.MaxRecord)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// ChainLeaves returns a copy of the Merkle leaf of every chain record.
func (s *Store) ChainLeaves() [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.chainLeaves)
}

func (s *Store) alertBatchPath(i uint64) string { return filepath.Join(s.dir, "alertbatch", num(i)) }

// PutAlertBatch stores the body of the alert batch whose KindAlertBatch
// record will be chain record i (P6-8 as amended: the chain keeps only
// its digest). It is written and synced before the record, and replaces
// a body left at i by a batch whose record was never written (and its
// delivered mark). The body is server-only: nothing serves it to a member
// or a witness. A retention prune of batch files, if one is added, must
// never remove the latest batch's file or mark (load reads them).
//
// The batch files are the server's alone, one per index, so they are
// written without s.mu: no other store call waits on their fsync.
func (s *Store) PutAlertBatch(i uint64, body []byte) error {
	if len(body) == 0 || len(body) > proto.MaxBodyAlertBatch {
		return fmt.Errorf("store: an alert batch of %d bytes", len(body))
	}
	if err := os.Remove(s.alertBatchPath(i) + deliveredSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writeAtomic(s.alertBatchPath(i), body)
}

// deliveredSuffix names a batch's delivered mark.
const deliveredSuffix = ".delivered"

// MarkAlertBatchDelivered records that the alerts of the batch at chain
// index i were mailed (T8-12, R5): at load a latest batch with no mark is
// mailed again. Written without s.mu, as PutAlertBatch.
func (s *Store) MarkAlertBatchDelivered(i uint64) error {
	return writeAtomic(s.alertBatchPath(i)+deliveredSuffix, []byte{1})
}

// AlertBatchDelivered reports whether the batch at chain index i has its
// delivered mark.
func (s *Store) AlertBatchDelivered(i uint64) (bool, error) {
	_, err := os.Stat(s.alertBatchPath(i) + deliveredSuffix)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// AlertBatch returns the stored body of the alert batch at chain index i
// (ErrNotFound when there is none). The caller checks it against the
// record's digest.
func (s *Store) AlertBatch(i uint64) ([]byte, error) {
	return readFile(s.alertBatchPath(i), proto.MaxBodyAlertBatch)
}
