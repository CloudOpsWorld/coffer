package items

// Re-sharing (Desmedt–Jajodia 1997; rulings P2-6, P2-13, P2-14, P2-17).
// A job moves the sharing of a_v from the def of one epoch (from) to the
// def of a later one (to), which every party derives from the verified
// state (DefFor, checked by CheckJob). from.K holders of from each split
// their own share's y among to's holders with threshold to.K
// (NewSubShares) and send one signed SubShare, sealed to its recipient,
// per holder of to. Each holder of to then combines exactly from.K
// sub-shares of distinct senders with the senders' Lagrange weights
// (DeriveShare): the result is its share of a new polynomial with the same
// value a_v at 0. It seals that share to itself and signs a ShareRecord of
// to that names the senders (SendersHash). Nothing here rebuilds a_v:
// shamir.Combine is never called (only items.GrantKey combines).
//
// A sender that sends a wrong y cannot be detected here: the sub-shares are
// sealed, and nothing commits to the senders' polynomials. The damage
// shows as ErrSharesCorrupt when a grantee opens the version (P2-17); the
// signature on each sub-share and the record's SendersHash attribute the
// bytes to the senders the server froze for the epoch (P2-14).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// DomainSubShare is the signature domain of a SubShare.
const DomainSubShare = "item/sub-share"

const (
	subShareInfo = "coffer team sub-share\x00"
	sendersLabel = "coffer team senders\x00"

	subShareSize = 16 + 16 + 8 + 4 + 4 + 32 + 32 + 32 + 1 + 32 + 1 + 4 + keyBoxSize

	// MaxSignedSubShare is the largest encoded wire.Signed of a SubShare.
	MaxSignedSubShare = 1 + 32 + 4 + len(DomainSubShare) + 4 + subShareSize + 4 + 64
)

// SubShare is one sender's sub-share for one recipient in the job from
// epoch FromEpoch (def hash FromDef) to ToEpoch (ToDef) of version V. It is
// signed by Sender, a holder of the from def at SenderX, under
// DomainSubShare. Sealed is the 32-byte sub-share y sealed to Recipient, a
// holder of the to def at RecipientX, with info subShareSealInfo. A holder
// of both defs sends one to itself.
type SubShare struct {
	TeamID, ItemID     [16]byte
	V                  uint64
	FromEpoch, ToEpoch uint32
	FromDef, ToDef     [32]byte
	Sender             [32]byte
	SenderX            uint8
	Recipient          [32]byte
	RecipientX         uint8
	Sealed             []byte
}

// Marshal is the canonical sub-share body: TeamID ‖ ItemID ‖ U64(V) ‖
// U32(FromEpoch) ‖ U32(ToEpoch) ‖ FromDef ‖ ToDef ‖ Sender ‖ U8(SenderX) ‖
// Recipient ‖ U8(RecipientX) ‖ Bytes(Sealed).
func (s SubShare) Marshal() []byte {
	var e wire.Enc
	e.Fixed(s.TeamID[:])
	e.Fixed(s.ItemID[:])
	e.U64(s.V)
	e.U32(s.FromEpoch)
	e.U32(s.ToEpoch)
	e.Fixed(s.FromDef[:])
	e.Fixed(s.ToDef[:])
	e.Fixed(s.Sender[:])
	e.U8(s.SenderX)
	e.Fixed(s.Recipient[:])
	e.U8(s.RecipientX)
	e.Bytes(s.Sealed)
	return e.Out()
}

// UnmarshalSubShare strictly decodes a sub-share body: bounded, V ≥ 1,
// non-zero x's, ToEpoch > FromEpoch, an exact sealed size, no trailing
// bytes.
func UnmarshalSubShare(b []byte) (SubShare, error) {
	d := wire.NewDec(b, subShareSize)
	var s SubShare
	copy(s.TeamID[:], d.Fixed(16))
	copy(s.ItemID[:], d.Fixed(16))
	s.V = d.U64()
	s.FromEpoch = d.U32()
	s.ToEpoch = d.U32()
	copy(s.FromDef[:], d.Fixed(32))
	copy(s.ToDef[:], d.Fixed(32))
	copy(s.Sender[:], d.Fixed(32))
	s.SenderX = d.U8()
	copy(s.Recipient[:], d.Fixed(32))
	s.RecipientX = d.U8()
	s.Sealed = d.Bytes(keyBoxSize)
	if err := d.Done(); err != nil {
		return SubShare{}, fmt.Errorf("%w: sub-share: %w", ErrMalformed, err)
	}
	if s.V == 0 || s.SenderX == 0 || s.RecipientX == 0 || s.ToEpoch <= s.FromEpoch || len(s.Sealed) != keyBoxSize {
		return SubShare{}, fmt.Errorf("%w: sub-share fields", ErrMalformed)
	}
	return s, nil
}

// SendersHash names the senders of a re-share (P2-14): SHA-256("coffer
// team senders\x00" ‖ the key ids in ascending order). The order of
// senders does not matter; the slice is not modified.
func SendersHash(senders [][32]byte) [32]byte {
	ids := slices.Clone(senders)
	slices.SortFunc(ids, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	h.Write([]byte(sendersLabel))
	for _, id := range ids {
		h.Write(id[:])
	}
	return [32]byte(h.Sum(nil))
}

// subShareSealInfo binds a sealed sub-share to the version context, the
// two epochs, the sender and the recipient: label(subShareInfo, ctx,
// U32(from), U32(to), sender, recipient).
func subShareSealInfo(ctx []byte, from, to uint32, sender, recipient [32]byte) string {
	var e wire.Enc
	e.U32(from)
	e.U32(to)
	return string(label(subShareInfo, ctx, e.Out(), sender[:], recipient[:]))
}

// checkPair checks that from and to are well-formed defs of one version
// (team, item, V and VersionHash), that to's epoch is after from's and
// that to.K is at least from.K (teamlog.ErrNeedsKeyCheck otherwise).
func checkPair(from, to ShareDef) error {
	if _, err := UnmarshalShareDef(from.Marshal()); err != nil {
		return fmt.Errorf("%w: from def: %w", ErrBadVersion, err)
	}
	if _, err := UnmarshalShareDef(to.Marshal()); err != nil {
		return fmt.Errorf("%w: to def: %w", ErrBadVersion, err)
	}
	if from.TeamID != to.TeamID || from.ItemID != to.ItemID || from.V != to.V || from.VersionHash != to.VersionHash {
		return fmt.Errorf("%w: the defs are of different versions", ErrBadVersion)
	}
	if to.Epoch <= from.Epoch {
		return fmt.Errorf("%w: epoch %d does not follow epoch %d", ErrBadVersion, to.Epoch, from.Epoch)
	}
	// A re-share keeps or raises K, never lowers it (final review I-1):
	// with a lower K the sub-shares carry more of a_v than the old
	// threshold allowed (with K 1, each is its sender's whole share), so
	// fewer admins than the old K, or one, would hold a_v. Lowering a
	// threshold is a weakening, which needs security keys (plan 3).
	if to.K < from.K {
		return fmt.Errorf("%w: a re-share from K %d down to K %d", teamlog.ErrNeedsKeyCheck, from.K, to.K)
	}
	return nil
}

// defOf reports whether def is of ver: team, item, V and VersionHash.
func defOf(ver Version, def ShareDef) bool {
	return def.TeamID == ver.TeamID && def.ItemID == ver.ItemID && def.V == ver.V && def.VersionHash == versionHashOf(ver.Marshal())
}

// CheckJob checks a re-share job of ver (whose signed body hashes to
// versionHash) against st, the verified state now: from and to are
// well-formed defs of ver with to.Epoch > from.Epoch, and to is, byte for
// byte, DefFor(st, ver, versionHash, to.Epoch): the scope's current admins
// as holders and the policy k as K (a holder who is not an admin:
// ErrNotAdmin; any other difference: ErrBadVersion). from is the caller's
// trusted def of the current complete epoch; whether a sender is still an
// admin is the caller's check (P2-14).
func CheckJob(st *teamlog.State, ver Version, versionHash [32]byte, from, to ShareDef) error {
	if st == nil {
		return fmt.Errorf("%w: no state", ErrBadVersion)
	}
	if versionHash != versionHashOf(ver.Marshal()) {
		return fmt.Errorf("%w: the version hash is not ver's", ErrBadVersion)
	}
	if err := checkPair(from, to); err != nil {
		return err
	}
	if !defOf(ver, from) {
		return fmt.Errorf("%w: the defs are not of this version", ErrBadVersion)
	}
	want, err := DefFor(st, ver, versionHash, to.Epoch)
	if err != nil {
		return err
	}
	if !bytes.Equal(to.Marshal(), want.Marshal()) {
		for _, h := range to.Holders {
			if !isScopeAdmin(st, ver.Scope, h.Key) {
				return fmt.Errorf("%w: a holder of epoch %d is not an admin of the scope", ErrNotAdmin, to.Epoch)
			}
		}
		return fmt.Errorf("%w: the def of epoch %d is not the scope's (its admins and policy k)", ErrBadVersion, to.Epoch)
	}
	return nil
}

// subMatches reports whether s belongs to the job from → to (fh, th their
// hashes): the team, item and version, both epochs and def hashes, and
// (Sender, SenderX) a holder of from, (Recipient, RecipientX) one of to.
func subMatches(s SubShare, from, to ShareDef, fh, th [32]byte) bool {
	sx, okS := from.holder(s.Sender)
	rx, okR := to.holder(s.Recipient)
	return okS && okR && sx == s.SenderX && rx == s.RecipientX &&
		s.TeamID == from.TeamID && s.ItemID == from.ItemID && s.V == from.V &&
		s.FromEpoch == from.Epoch && s.ToEpoch == to.Epoch && s.FromDef == fh && s.ToDef == th
}

// NewSubShares is me's part of the job from → to of ver: it opens me's
// share from rec, its record of from (ShareOf: me must hold rec in from),
// splits the share's y among to's holders with threshold to.K
// (shamir.SubShares), seals each sub-share's y to its holder's key in
// recipients (which must hold every holder of to under its own key id) and
// signs one SubShare per holder of to, in to's holder order. The share and
// the sub-shares are wiped before return. It checks the defs as a pair, not
// against the state: run CheckJob first.
func NewSubShares(ver Version, from ShareDef, rec ShareRecord, to ShareDef, me *identity.Identity, recipients map[[32]byte]identity.Public) ([]wire.Signed, error) {
	if err := checkPair(from, to); err != nil {
		return nil, err
	}
	if !defOf(ver, to) {
		return nil, fmt.Errorf("%w: the to def is not of this version", ErrBadVersion)
	}
	pubs := make([]identity.Public, len(to.Holders))
	xs := make([]byte, len(to.Holders))
	for i, h := range to.Holders {
		p, ok := recipients[h.Key]
		if !ok || !p.Valid() || wire.KeyID(p.Sign) != h.Key {
			return nil, fmt.Errorf("%w: no key for holder %d of epoch %d", ErrBadVersion, h.X, to.Epoch)
		}
		pubs[i], xs[i] = p, h.X
	}
	share, err := ShareOf(ver, from, rec, me)
	if err != nil {
		return nil, err
	}
	defer secmem.Wipe(share)
	subs, err := shamir.SubShares(share, int(to.K), xs, rand.Reader)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, s := range subs {
			secmem.Wipe(s)
		}
	}()
	ctx := ver.context()
	fh, th := from.Hash(), to.Hash()
	out := make([]wire.Signed, len(to.Holders))
	for i, h := range to.Holders {
		sealed, err := identity.SealTo(pubs[i].Enc, subShareSealInfo(ctx, from.Epoch, to.Epoch, rec.Holder, h.Key), subs[i][1:])
		if err != nil {
			return nil, err
		}
		s := SubShare{TeamID: ver.TeamID, ItemID: ver.ItemID, V: ver.V, FromEpoch: from.Epoch, ToEpoch: to.Epoch,
			FromDef: fh, ToDef: th, Sender: rec.Holder, SenderX: rec.X, Recipient: h.Key, RecipientX: h.X, Sealed: sealed}
		out[i] = wire.Sign(me.Sign, DomainSubShare, s.Marshal())
	}
	return out, nil
}

// VerifySubShare checks a signed sub-share of the job from → to: the
// domain, a strict body, the team, that the defs are a pair (checkPair)
// and that it belongs to them (subMatches), and that it is signed by its
// Sender with senderPub, the Sender's key (the caller looks it up in the
// verified state). It does not open the sealed y.
func VerifySubShare(teamID [16]byte, s wire.Signed, from, to ShareDef, senderPub ed25519.PublicKey) (SubShare, error) {
	if s.Domain != DomainSubShare {
		return SubShare{}, fmt.Errorf("%w: sub-share domain %q", ErrBadVersion, s.Domain)
	}
	ss, err := UnmarshalSubShare(s.Body)
	if err != nil {
		return SubShare{}, fmt.Errorf("%w: %w", ErrBadVersion, err)
	}
	if err := checkPair(from, to); err != nil {
		return SubShare{}, err
	}
	if ss.TeamID != teamID || from.TeamID != teamID || !subMatches(ss, from, to, from.Hash(), to.Hash()) {
		return SubShare{}, fmt.Errorf("%w: sub-share is not of this job", ErrBadVersion)
	}
	if s.Signer != ss.Sender || !wire.ValidEd25519(senderPub) || wire.KeyID(senderPub) != ss.Sender {
		return SubShare{}, fmt.Errorf("%w: sub-share signer", ErrBadVersion)
	}
	if err := s.Verify(senderPub); err != nil {
		return SubShare{}, fmt.Errorf("%w: sub-share: %w", ErrBadVersion, err)
	}
	return ss, nil
}

// DeriveShare is me's new share of the job from → to of ver, from subs,
// sub-shares that VerifySubShare accepted. It needs exactly from.K of
// them, of distinct senders (holders of from), all addressed to me at its x
// in to (ErrBadVersion otherwise). It opens each y (ErrOpen, naming the
// sender, if one does not open), combines them with the senders' Lagrange weights
// (shamir.CombineSubShares), seals the new share to me and signs, as me,
// the ShareRecord{Epoch: to.Epoch, DefHash: to.Hash(), Senders:
// SendersHash(the subs' senders), Holder: me} under DomainShare. Every y
// and the new share are wiped before return; a_v is never formed.
func DeriveShare(ver Version, from, to ShareDef, subs []SubShare, me *identity.Identity) (wire.Signed, error) {
	if err := checkTier(ver.Tier); err != nil {
		return wire.Signed{}, err
	}
	if me == nil || !me.Public().Valid() {
		return wire.Signed{}, fmt.Errorf("%w: bad identity", ErrBadVersion)
	}
	if err := checkPair(from, to); err != nil {
		return wire.Signed{}, err
	}
	if !defOf(ver, from) {
		return wire.Signed{}, fmt.Errorf("%w: the defs are not of this version", ErrBadVersion)
	}
	myID := wire.KeyID(me.Public().Sign)
	myX, ok := to.holder(myID)
	if !ok {
		return wire.Signed{}, fmt.Errorf("%w: not a holder of epoch %d", ErrBadVersion, to.Epoch)
	}
	if len(subs) != int(from.K) {
		return wire.Signed{}, fmt.Errorf("%w: %d sub-shares, need exactly %d", ErrBadVersion, len(subs), from.K)
	}
	fh, th := from.Hash(), to.Hash()
	senders := make([][32]byte, len(subs))
	xs := make([]byte, len(subs))
	seen := make(map[[32]byte]bool, len(subs))
	for i, s := range subs {
		if !subMatches(s, from, to, fh, th) || s.Recipient != myID || s.RecipientX != myX {
			return wire.Signed{}, fmt.Errorf("%w: a sub-share is not of this job or not to me", ErrBadVersion)
		}
		if seen[s.Sender] {
			return wire.Signed{}, fmt.Errorf("%w: two sub-shares of one sender", ErrBadVersion)
		}
		seen[s.Sender] = true
		senders[i], xs[i] = s.Sender, s.SenderX
	}
	ctx := ver.context()
	ys := make([][]byte, 0, len(subs))
	defer func() {
		for _, y := range ys {
			secmem.Wipe(y)
		}
	}()
	for _, s := range subs {
		// A y that does not open names its sender (final review, T6 m-1).
		y, err := me.Open(subShareSealInfo(ctx, from.Epoch, to.Epoch, s.Sender, myID), s.Sealed)
		if err != nil {
			return wire.Signed{}, fmt.Errorf("%w: the sub-share from sender %x (x %d)", ErrOpen, s.Sender[:8], s.SenderX)
		}
		if len(y) != shamir.SecretSize {
			secmem.Wipe(y)
			return wire.Signed{}, fmt.Errorf("%w: the sub-share from sender %x (x %d) has the wrong size", ErrOpen, s.Sender[:8], s.SenderX)
		}
		sub := make([]byte, shamir.ShareSize)
		sub[0] = myX
		copy(sub[1:], y)
		secmem.Wipe(y)
		ys = append(ys, sub)
	}
	share, err := shamir.CombineSubShares(xs, ys)
	if err != nil {
		return wire.Signed{}, fmt.Errorf("%w: %w", ErrBadVersion, err)
	}
	defer secmem.Wipe(share)
	sealed, err := identity.SealTo(me.Public().Enc, shareSealInfo(ctx, to.Epoch, myX, myID), share)
	if err != nil {
		return wire.Signed{}, err
	}
	rec := ShareRecord{TeamID: ver.TeamID, ItemID: ver.ItemID, V: ver.V, Epoch: to.Epoch, DefHash: th,
		Senders: SendersHash(senders), Holder: myID, X: myX, Sealed: sealed}
	return wire.Sign(me.Sign, DomainShare, rec.Marshal()), nil
}
