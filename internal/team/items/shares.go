package items

// Share sets (rulings P2-3, P2-12, P2-13). a_v is split k-of-N with
// Shamir over GF(2^8) (package shamir) among the admins of the item's
// scope. The split of one epoch is described by a ShareDef, canonical and
// unsigned, and each holder's share travels in its own signed ShareRecord,
// sealed to that holder and bound to the def by DefHash. Epoch 0 is
// written by the version's author together with the version (NewVersion,
// AcceptVersion); later epochs come from redistribution and are signed by
// their holder.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// DomainShare is the signature domain of a ShareRecord.
const DomainShare = "item/share"

const (
	versionHashLabel = "coffer team version\x00"
	defHashLabel     = "coffer team share def\x00"

	holderSize = 32 + 1
	defSize    = 16 + 16 + 8 + 32 + 4 + 1 + 4 + MaxShares*holderSize
	recordSize = 16 + 16 + 8 + 4 + 32 + 32 + 32 + 1 + 4 + shareSize

	// MaxShareDef is the largest encoded ShareDef (MaxShares holders).
	MaxShareDef = defSize
	// MaxSignedShare is the largest encoded wire.Signed of a ShareRecord.
	MaxSignedShare = 1 + 32 + 4 + len(DomainShare) + 4 + recordSize + 4 + 64
)

// VersionHash names a signed version: SHA-256("coffer team version\x00" ‖
// body). A ShareDef carries it, so a share set belongs to one version.
func VersionHash(s wire.Signed) [32]byte { return versionHashOf(s.Body) }

func versionHashOf(body []byte) [32]byte {
	return sha256.Sum256(label(versionHashLabel, body))
}

// Holder is one share holder: its key id and its x-coordinate.
type Holder struct {
	Key [32]byte
	X   uint8
}

// ShareDef describes the share set of one epoch of a version: K of the
// Holders' shares rebuild a_v. Holders are strictly ascending by key id,
// with X = index + 1 (P2-13).
type ShareDef struct {
	TeamID, ItemID [16]byte
	V              uint64
	VersionHash    [32]byte
	Epoch          uint32
	K              uint8
	Holders        []Holder
}

// Marshal is the canonical def: TeamID ‖ ItemID ‖ U64(V) ‖ VersionHash ‖
// U32(Epoch) ‖ U8(K) ‖ U32(count) ‖ count × (key id ‖ U8(x)).
func (d ShareDef) Marshal() []byte {
	var e wire.Enc
	e.Fixed(d.TeamID[:])
	e.Fixed(d.ItemID[:])
	e.U64(d.V)
	e.Fixed(d.VersionHash[:])
	e.U32(d.Epoch)
	e.U8(d.K)
	e.U32(uint32(len(d.Holders)))
	for _, h := range d.Holders {
		e.Fixed(h.Key[:])
		e.U8(h.X)
	}
	return e.Out()
}

// Hash is SHA-256("coffer team share def\x00" ‖ Marshal()).
func (d ShareDef) Hash() [32]byte { return sha256.Sum256(label(defHashLabel, d.Marshal())) }

// holder returns the x of key in d, and whether key is a holder.
func (d ShareDef) holder(key [32]byte) (uint8, bool) {
	for _, h := range d.Holders {
		if h.Key == key {
			return h.X, true
		}
	}
	return 0, false
}

// UnmarshalShareDef strictly decodes a def: bounded, holders strictly
// ascending by key id with X = index + 1, 1 ≤ K ≤ len(Holders) ≤
// MaxShares, V ≥ 1, no trailing bytes.
func UnmarshalShareDef(b []byte) (ShareDef, error) {
	d := wire.NewDec(b, defSize)
	var def ShareDef
	copy(def.TeamID[:], d.Fixed(16))
	copy(def.ItemID[:], d.Fixed(16))
	def.V = d.U64()
	copy(def.VersionHash[:], d.Fixed(32))
	def.Epoch = d.U32()
	def.K = d.U8()
	n := d.U32()
	if n == 0 || n > MaxShares {
		d.Fail(ErrMalformed)
	}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		k := d.Fixed(32)
		x := d.U8()
		if d.Err() != nil {
			break
		}
		if int(x) != int(i)+1 || (i > 0 && bytes.Compare(def.Holders[i-1].Key[:], k) >= 0) {
			d.Fail(ErrMalformed)
			break
		}
		def.Holders = append(def.Holders, Holder{Key: [32]byte(k), X: x})
	}
	if err := d.Done(); err != nil {
		return ShareDef{}, fmt.Errorf("%w: share def: %w", ErrMalformed, err)
	}
	if def.K == 0 || int(def.K) > len(def.Holders) || def.V == 0 {
		return ShareDef{}, fmt.Errorf("%w: share def fields", ErrMalformed)
	}
	return def, nil
}

// DefFor is the def every party derives for epoch of ver from st (P2-13):
// the holders are st.ScopeAdmins(ver.Scope), sorted by key id, with x =
// index + 1, and K is the effective policy's k for the scope and tier.
func DefFor(st *teamlog.State, ver Version, versionHash [32]byte, epoch uint32) (ShareDef, error) {
	if st == nil {
		return ShareDef{}, fmt.Errorf("%w: no state", ErrBadVersion)
	}
	if err := checkTier(ver.Tier); err != nil {
		return ShareDef{}, err
	}
	admins := st.ScopeAdmins(ver.Scope)
	if len(admins) == 0 {
		return ShareDef{}, fmt.Errorf("%w: scope %q has no admins", ErrBadVersion, ver.Scope)
	}
	if len(admins) > MaxShares {
		return ShareDef{}, fmt.Errorf("%w: %d admins, at most %d", ErrTooLarge, len(admins), MaxShares)
	}
	k := st.Policy(ver.Scope, uint8(ver.Tier)).K
	if k == 0 || int(k) > len(admins) {
		return ShareDef{}, fmt.Errorf("%w: policy k %d with %d admins", ErrBadVersion, k, len(admins))
	}
	def := ShareDef{TeamID: ver.TeamID, ItemID: ver.ItemID, V: ver.V, VersionHash: versionHash, Epoch: epoch, K: k,
		Holders: make([]Holder, len(admins))}
	for i, id := range admins {
		def.Holders[i] = Holder{Key: id, X: uint8(i + 1)}
	}
	return def, nil
}

// ShareRecord is one holder's share of an epoch, sealed to that holder,
// signed under DomainShare (by the author for epoch 0, by the holder
// after). Senders is SendersHash of the redistribution's senders, zero for
// epoch 0.
type ShareRecord struct {
	TeamID, ItemID [16]byte
	V              uint64
	Epoch          uint32
	DefHash        [32]byte
	Senders        [32]byte
	Holder         [32]byte
	X              uint8
	Sealed         []byte
}

// Marshal is the canonical record body: TeamID ‖ ItemID ‖ U64(V) ‖
// U32(Epoch) ‖ DefHash ‖ Senders ‖ Holder ‖ U8(X) ‖ Bytes(Sealed).
func (r ShareRecord) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.TeamID[:])
	e.Fixed(r.ItemID[:])
	e.U64(r.V)
	e.U32(r.Epoch)
	e.Fixed(r.DefHash[:])
	e.Fixed(r.Senders[:])
	e.Fixed(r.Holder[:])
	e.U8(r.X)
	e.Bytes(r.Sealed)
	return e.Out()
}

// UnmarshalShareRecord strictly decodes a record body: bounded, an exact
// sealed size, X ≠ 0, a zero Senders for epoch 0, no trailing bytes.
func UnmarshalShareRecord(b []byte) (ShareRecord, error) {
	d := wire.NewDec(b, recordSize)
	var r ShareRecord
	copy(r.TeamID[:], d.Fixed(16))
	copy(r.ItemID[:], d.Fixed(16))
	r.V = d.U64()
	r.Epoch = d.U32()
	copy(r.DefHash[:], d.Fixed(32))
	copy(r.Senders[:], d.Fixed(32))
	copy(r.Holder[:], d.Fixed(32))
	r.X = d.U8()
	r.Sealed = d.Bytes(shareSize)
	if err := d.Done(); err != nil {
		return ShareRecord{}, fmt.Errorf("%w: share record: %w", ErrMalformed, err)
	}
	if len(r.Sealed) != shareSize || r.X == 0 || (r.Epoch == 0 && r.Senders != [32]byte{}) {
		return ShareRecord{}, fmt.Errorf("%w: share record fields", ErrMalformed)
	}
	return r, nil
}

// matches reports whether r belongs to def: the same team, item, version
// and epoch, DefHash = def.Hash(), and (Holder, X) one of def's holders.
func (r ShareRecord) matches(def ShareDef) bool {
	x, ok := def.holder(r.Holder)
	return ok && x == r.X && r.TeamID == def.TeamID && r.ItemID == def.ItemID && r.V == def.V &&
		r.Epoch == def.Epoch && r.DefHash == def.Hash()
}

// shareSealInfo binds a sealed share to the version context, the epoch,
// the x and the holder: label(shareInfo, ctx, U32(epoch), U8(x), holder).
func shareSealInfo(ctx []byte, epoch uint32, x uint8, holder [32]byte) string {
	var e wire.Enc
	e.U32(epoch)
	e.U8(x)
	return string(label(shareInfo, ctx, e.Out(), holder[:]))
}

// VerifyShareRecord checks a signed record of def: the domain, a strict
// body, the team, that it matches def (DefHash, epoch, version and its
// (Holder, X) in def), and the signer: author for epoch 0, the holder
// itself for a later epoch. signerPub is that signer's key (the caller
// looks it up; the author may have left since).
func VerifyShareRecord(teamID [16]byte, s wire.Signed, def ShareDef, signerPub ed25519.PublicKey, author [32]byte) (ShareRecord, error) {
	if s.Domain != DomainShare {
		return ShareRecord{}, fmt.Errorf("%w: share record domain %q", ErrBadVersion, s.Domain)
	}
	rec, err := UnmarshalShareRecord(s.Body)
	if err != nil {
		return ShareRecord{}, err
	}
	if rec.TeamID != teamID || def.TeamID != teamID || !rec.matches(def) {
		return ShareRecord{}, fmt.Errorf("%w: share record is not of this share set", ErrBadVersion)
	}
	signer := rec.Holder
	if rec.Epoch == 0 {
		signer = author
	}
	if s.Signer != signer || !wire.ValidEd25519(signerPub) || wire.KeyID(signerPub) != signer {
		return ShareRecord{}, fmt.Errorf("%w: share record signer", ErrBadVersion)
	}
	if err := s.Verify(signerPub); err != nil {
		return ShareRecord{}, fmt.Errorf("%w: share record: %w", ErrBadVersion, err)
	}
	return rec, nil
}

// ShareOf opens id's own share of ver from rec, a record of def. It checks
// that def is of ver (team, item, version and VersionHash), that rec
// matches def and is id's, and that the share's x is rec.X. It returns the
// 33-byte share x ‖ y, which the caller wipes. Every failure is ErrOpen
// (or ErrNotImplemented / ErrTier).
func ShareOf(ver Version, def ShareDef, rec ShareRecord, id *identity.Identity) ([]byte, error) {
	if err := checkTier(ver.Tier); err != nil {
		return nil, err
	}
	if id == nil {
		return nil, ErrOpen
	}
	p := id.Public()
	if !p.Valid() {
		return nil, ErrOpen
	}
	me := wire.KeyID(p.Sign)
	if def.TeamID != ver.TeamID || def.ItemID != ver.ItemID || def.V != ver.V ||
		def.VersionHash != versionHashOf(ver.Marshal()) || !rec.matches(def) || rec.Holder != me {
		return nil, ErrOpen
	}
	share, err := id.Open(shareSealInfo(ver.context(), rec.Epoch, rec.X, me), rec.Sealed)
	if err != nil {
		return nil, ErrOpen
	}
	if len(share) != shamir.ShareSize || share[0] != rec.X {
		secmem.Wipe(share)
		return nil, ErrOpen
	}
	return share, nil
}
