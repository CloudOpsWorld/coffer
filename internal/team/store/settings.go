package store

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"coffer/internal/team/proto"
	"coffer/internal/team/wire"
)

// Settings (P6-14): each applied setting (a decoy mark or the alert
// thresholds, signed by two admins) is kept as its own file under
// settings/<kind><target>/ (kind one byte and target 16, in hex), numbered
// 0, 1, ... in the order applied, and the latest of each target is indexed
// in memory at Open. The store checks no rules and does not decode the
// body: the server does, before it writes. Pending settings are never
// stored (P6-22).

// StoredSetting is an applied setting: its kind, its target (the item of
// a decoy mark, zero for the alert thresholds), the signed body and the
// signatures, opaque to the store.
type StoredSetting struct {
	Kind   uint8
	Target [16]byte
	Body   []byte
	Sigs   [][]byte
}

// settingKey names one target's settings.
type settingKey struct {
	kind   uint8
	target [16]byte
}

// settingState is one target's applied settings: how many there are and
// the latest.
type settingState struct {
	count  uint64
	latest StoredSetting
}

const (
	// maxSettingSig caps one stored signature (a wire.Signed of the body).
	maxSettingSig = 4 << 10
	// maxSettingFile caps a stored setting.
	maxSettingFile = 1 + 16 + 4 + proto.MaxBodySetting + 2 + proto.MaxSettingSigs*(4+maxSettingSig)
)

func (s *Store) settingDir(k settingKey) string {
	return filepath.Join(s.dir, "settings", hex.EncodeToString(append([]byte{k.kind}, k.target[:]...)))
}

func encodeSetting(st StoredSetting) []byte {
	var e wire.Enc
	e.U8(st.Kind)
	e.Fixed(st.Target[:])
	e.Bytes(st.Body)
	e.U16(uint16(len(st.Sigs)))
	for _, sg := range st.Sigs {
		e.Bytes(sg)
	}
	return e.Out()
}

func decodeSetting(b []byte) (StoredSetting, error) {
	d := wire.NewDec(b, maxSettingFile)
	var st StoredSetting
	st.Kind = d.U8()
	copy(st.Target[:], d.Fixed(16))
	st.Body = d.Bytes(proto.MaxBodySetting)
	n := d.U16()
	if n == 0 || n > proto.MaxSettingSigs {
		return StoredSetting{}, fmt.Errorf("%d signatures", n)
	}
	for range n {
		st.Sigs = append(st.Sigs, d.Bytes(maxSettingSig))
	}
	if err := d.Done(); err != nil {
		return StoredSetting{}, err
	}
	if len(st.Body) == 0 {
		return StoredSetting{}, errors.New("empty body")
	}
	return st, nil
}

// indexSettings loads the latest applied setting of every target (called
// by index). Settings are durable state: a gap in a target's files, or a
// latest file that does not decode or names another target, is ErrCorrupt.
func (s *Store) indexSettings() error {
	return s.eachHexDir("settings", 17, func(id []byte, dir string) error {
		k := settingKey{kind: id[0], target: [16]byte(id[1:])}
		n, err := countSeq(dir, "")
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		b, err := readFile(filepath.Join(dir, num(n-1)), maxSettingFile)
		if err != nil {
			return fmt.Errorf("%w: setting %s: %v", ErrCorrupt, dir, err)
		}
		st, err := decodeSetting(b)
		if err != nil || st.Kind != k.kind || st.Target != k.target {
			return fmt.Errorf("%w: setting %s: %v", ErrCorrupt, dir, err)
		}
		s.settings[k] = &settingState{count: n, latest: st}
		return nil
	})
}

// PutSetting stores an applied setting of kind for target, its signed
// body and signatures (1 to proto.MaxSettingSigs), as that target's
// latest: one new file, written atomically.
func (s *Store) PutSetting(kind uint8, target [16]byte, body []byte, sigs [][]byte) error {
	if len(body) == 0 || len(body) > proto.MaxBodySetting || len(sigs) == 0 || len(sigs) > proto.MaxSettingSigs {
		return fmt.Errorf("store: a setting needs a body of 1 to %d bytes and 1 to %d signatures", proto.MaxBodySetting, proto.MaxSettingSigs)
	}
	st := StoredSetting{Kind: kind, Target: target, Body: bytes.Clone(body)}
	for _, sg := range sigs {
		if len(sg) == 0 || len(sg) > maxSettingSig {
			return fmt.Errorf("store: a setting signature of %d bytes", len(sg))
		}
		st.Sigs = append(st.Sigs, bytes.Clone(sg))
	}
	k := settingKey{kind, target}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.settings[k]
	var n uint64
	if cur != nil {
		n = cur.count
	}
	if err := writeAtomic(filepath.Join(s.settingDir(k), num(n)), encodeSetting(st)); err != nil {
		return err
	}
	s.settings[k] = &settingState{count: n + 1, latest: st}
	return nil
}

func cloneSetting(st StoredSetting) StoredSetting {
	st.Body = bytes.Clone(st.Body)
	sigs := make([][]byte, len(st.Sigs))
	for i, sg := range st.Sigs {
		sigs[i] = bytes.Clone(sg)
	}
	st.Sigs = sigs
	return st
}

// Setting returns the latest applied setting of kind for target
// (ErrNotFound if none).
func (s *Store) Setting(kind uint8, target [16]byte) (StoredSetting, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.settings[settingKey{kind, target}]
	if cur == nil {
		return StoredSetting{}, ErrNotFound
	}
	return cloneSetting(cur.latest), nil
}

// Settings returns the latest applied setting of every target of kind,
// by target.
func (s *Store) Settings(kind uint8) []StoredSetting {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []StoredSetting
	for k, st := range s.settings {
		if k.kind == kind {
			out = append(out, cloneSetting(st.latest))
		}
	}
	slices.SortFunc(out, func(a, b StoredSetting) int { return bytes.Compare(a.Target[:], b.Target[:]) })
	return out
}
