package items

// Group grants (plan 3, spec §6.2, §10.6). A group approval seals the
// approver's share once, to the group key (ApproveGroup), instead of to the
// requester. When the group re-keys, a current member moves every share of
// a live grant to the new key (NewRewraps): a re-wrap is signed by that
// member and kept outside the approval's signature, as reason envelopes
// are (R40a). GroupGrantKey opens a group grant with a member's opened
// group key, from the approvals or from one re-key's re-wraps, never a mix.

import (
	"fmt"
	"slices"

	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
	"coffer/internal/team/groupkey"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// DomainRewrap signs a re-wrap.
const DomainRewrap = "item/rewrap"

const (
	groupShareLabel = "coffer team group share\x00"
	rewrapLabel     = "coffer team group rewrap\x00"

	rewrapSize = 16 + 16 + 16 + 8 + 32 + 16 + 4 + 32 + 32 + 4 + shareSize

	// MaxSignedRewrap is the encoded size of a signed re-wrap (its body
	// has a fixed size when valid).
	MaxSignedRewrap = 1 + 32 + 4 + len(DomainRewrap) + 4 + rewrapSize + 4 + 64
)

// GroupKeyClass is the class of group key that a grant of tier is sealed
// to (P3-1): standard and sensitive use groupkey.ClassMember; top is not
// implemented (ErrNotImplemented), an unknown tier is ErrTier. It is the
// one place that chooses the class: plan 4 changes it for top.
func GroupKeyClass(tier Tier) (uint8, error) {
	switch tier {
	case TierStandard, TierSensitive:
		return groupkey.ClassMember, nil
	case TierTop:
		return 0, ErrNotImplemented
	}
	return 0, fmt.Errorf("%w %d", ErrTier, tier)
}

// u32 is the big-endian encoding of v (wire.Enc.U32), for the seal infos
// of grant.go and group.go.
func u32(v uint32) []byte {
	var e wire.Enc
	e.U32(v)
	return e.Out()
}

// groupShareInfo binds an approver's share sealed to a group key to the
// version context, the grant id, the group, the share's epoch and the
// key's re-key count and hash: label("coffer team group share\x00", ctx,
// grantID, group, U32(epoch), U32(rekey), keyHash).
func groupShareInfo(ver *Version, grantID, group [16]byte, epoch, rekey uint32, keyHash [32]byte) string {
	return string(label(groupShareLabel, ver.context(), grantID[:], group[:], u32(epoch), u32(rekey), keyHash[:]))
}

// rewrapInfo binds a re-wrapped share to the version context, the grant
// id, the approver whose share it is and the new key's re-key count and
// hash: label("coffer team group rewrap\x00", ctx, grantID, approver,
// U32(rekey), keyHash).
func rewrapInfo(ver *Version, grantID [16]byte, approver [32]byte, rekey uint32, keyHash [32]byte) string {
	return string(label(rewrapLabel, ver.context(), grantID[:], approver[:], u32(rekey), keyHash[:]))
}

// checkGroupApproval is checkApproval's group branch (non-zero app.Group),
// after the approver was found to be an admin of ver.Scope: the group is
// live and of ver.Scope (ErrNoGrant); the tier has a group key class
// (GroupKeyClass); the rights are use only (P3-7, ErrNoGrant); the approver
// is not in the group (P3-6, ErrApproverInGroup); the key hash is set and
// GroupRekey is at most the group's (ErrNoGrant). The grantee is not
// checked against the scope (PF3-4).
func checkGroupApproval(st *teamlog.State, ver Version, app Approval) error {
	g, ok := st.Group(app.Group)
	if !ok || g.Scope != ver.Scope {
		return fmt.Errorf("%w: group %x is not a live group of scope %q", ErrNoGrant, app.Group, ver.Scope)
	}
	if _, err := GroupKeyClass(ver.Tier); err != nil {
		return err
	}
	if app.Rights != RightsUse {
		return fmt.Errorf("%w: a group grant is use only (rights %d)", ErrNoGrant, app.Rights)
	}
	if g.Members[app.Approver] {
		return ErrApproverInGroup
	}
	if app.GroupKeyHash == ([32]byte{}) || app.GroupRekey > g.Rekey {
		return fmt.Errorf("%w: group key at rekey %d, group at %d", ErrNoGrant, app.GroupRekey, g.Rekey)
	}
	return nil
}

// ApproveGroup is Approve for a group grant: it opens approver's own share
// of ver from rec, a record of def, seals it to the group key gk, and signs
// the approval. app.Grantee must be set by the caller to the requester's
// key id. It sets TeamID, ItemID, V, Tier, Scope, Approver, Epoch, K,
// DefHash, Group, GroupRekey and GroupKeyHash (gk's), GrantID =
// GrantIDFor(team, app.RequestID, item, app.Grantee, V), and
// ShareToGrantee = SealTo(gk.Public, groupShareInfo, x ‖ y). The rights
// must be use (ErrNoGrant). gk must come from groupkey.VerifyKey on the
// approver's verified state, at the group's current Rekey. The share is
// wiped before return. Like Approve, it does not check validity:
// ValidGrant does.
func ApproveGroup(ver Version, def ShareDef, rec ShareRecord, approver *identity.Identity, gk groupkey.Key, app Approval) (wire.Signed, error) {
	class, err := GroupKeyClass(ver.Tier)
	if err != nil {
		return wire.Signed{}, err
	}
	if app.Grantee == ([32]byte{}) || !validReasonC(app.ReasonC) {
		return wire.Signed{}, fmt.Errorf("%w: bad grantee or reason", ErrMalformed)
	}
	if app.Rights != RightsUse {
		return wire.Signed{}, fmt.Errorf("%w: a group grant is use only", ErrNoGrant)
	}
	if gk.TeamID != ver.TeamID || gk.GroupID == ([16]byte{}) || gk.Class != class || len(gk.Public) != xwing.PublicKeySize {
		return wire.Signed{}, fmt.Errorf("%w: group key is not of this team and tier", ErrMalformed)
	}
	share, err := ShareOf(ver, def, rec, approver)
	if err != nil {
		return wire.Signed{}, err
	}
	defer secmem.Wipe(share)
	app.TeamID, app.ItemID, app.V, app.Tier, app.Scope = ver.TeamID, ver.ItemID, ver.V, ver.Tier, ver.Scope
	app.Approver = wire.KeyID(approver.Public().Sign)
	app.GrantID = GrantIDFor(ver.TeamID, app.RequestID, ver.ItemID, app.Grantee, ver.V)
	app.Epoch, app.K, app.DefHash = def.Epoch, def.K, def.Hash()
	app.Group, app.GroupRekey, app.GroupKeyHash = gk.GroupID, gk.Rekey, gk.Hash()
	info := groupShareInfo(&ver, app.GrantID, app.Group, app.Epoch, app.GroupRekey, app.GroupKeyHash)
	if app.ShareToGrantee, err = identity.SealTo(gk.Public, info, share); err != nil {
		return wire.Signed{}, err
	}
	return wire.Sign(approver.Sign, DomainApproval, app.Marshal()), nil
}

// CheckGroupApprovable refuses a new group approval in (scope, tier) for
// group on st (PF3-6): every refusal of CheckApprovable; a group that is
// not live or not of scope (ErrNoGrant); and fewer admins of scope outside
// the group than need (ErrGroupNoApprovers, P3-15). The caller passes need
// = max(policy k, the share epoch's K); a need below the policy k counts
// as the policy k.
func CheckGroupApprovable(st *teamlog.State, scope string, tier Tier, group [16]byte, need int) error {
	if err := CheckApprovable(st, scope, tier); err != nil {
		return err
	}
	g, ok := st.Group(group)
	if !ok || g.Scope != scope {
		return fmt.Errorf("%w: group %x is not a live group of scope %q", ErrNoGrant, group, scope)
	}
	need = max(need, int(st.Policy(scope, uint8(tier)).K))
	outside := 0
	for _, id := range st.ScopeAdmins(scope) {
		if !g.Members[id] {
			outside++
		}
	}
	if outside < need {
		return fmt.Errorf("%w: %s has %d admins outside the group, and the grant needs %d", ErrGroupNoApprovers, scope, outside, need)
	}
	return nil
}

// Rewrap is one approval's share of a group grant moved to a newer group
// key by a current member (the Rewrapper), signed under DomainRewrap.
// Sealed is SealTo(the key's Public, rewrapInfo, x ‖ y). Approver names
// the approval whose share it carries; Rekey and KeyHash name the key.
type Rewrap struct {
	TeamID, GrantID, ItemID [16]byte
	V                       uint64
	Approver                [32]byte
	Group                   [16]byte
	Rekey                   uint32
	KeyHash                 [32]byte
	Rewrapper               [32]byte
	Sealed                  []byte
}

// Marshal is the canonical re-wrap body.
func (r Rewrap) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.TeamID[:])
	e.Fixed(r.GrantID[:])
	e.Fixed(r.ItemID[:])
	e.U64(r.V)
	e.Fixed(r.Approver[:])
	e.Fixed(r.Group[:])
	e.U32(r.Rekey)
	e.Fixed(r.KeyHash[:])
	e.Fixed(r.Rewrapper[:])
	e.Bytes(r.Sealed)
	return e.Out()
}

// UnmarshalRewrap strictly decodes a re-wrap body: bounded, a sealed share
// of exactly the size of a sealed 33-byte share, no trailing bytes.
func UnmarshalRewrap(b []byte) (Rewrap, error) {
	d := wire.NewDec(b, rewrapSize)
	var r Rewrap
	copy(r.TeamID[:], d.Fixed(16))
	copy(r.GrantID[:], d.Fixed(16))
	copy(r.ItemID[:], d.Fixed(16))
	r.V = d.U64()
	copy(r.Approver[:], d.Fixed(32))
	copy(r.Group[:], d.Fixed(16))
	r.Rekey = d.U32()
	copy(r.KeyHash[:], d.Fixed(32))
	copy(r.Rewrapper[:], d.Fixed(32))
	r.Sealed = d.Bytes(shareSize)
	if err := d.Done(); err != nil {
		return Rewrap{}, fmt.Errorf("%w: re-wrap: %w", ErrMalformed, err)
	}
	if len(r.Sealed) != shareSize {
		return Rewrap{}, fmt.Errorf("%w: re-wrap: sealed share of %d bytes", ErrMalformed, len(r.Sealed))
	}
	return r, nil
}

// NewRewraps moves every share of the group grant g to the newer group key
// to, as me, a current member: one signed re-wrap per approval, in
// approval order. Each share is opened from the approval when from's
// rekey is g.GroupRekey (from must then be the key the approvals name), or
// from the matching re-wrap of fromRewraps when from's rekey is above it
// (one per approval, all at from's rekey and hash), sealed to to, signed,
// and wiped. to must be of g's group, with a rekey above from's.
//
// Before it seals anything, it combines the shares it opened and checks
// them against ver.ACommit (P6-15), wiping a_v at once: a member of the
// group, inside items, as the open check of a cached unlimited grant
// does (T8-3a); no agent rebuilds a_v for a re-share job (§17). A
// mismatch is *RewrapCorruptError (ErrSharesCorrupt), naming the
// approvers whose shares were used, the version's author (who made the
// commitment) and the re-wrappers of fromRewraps, in that order, and no
// re-wrap is made: bad shares never travel to the next key.
//
// g must come from ValidGrant, to from groupkey.VerifyKey and fromRewraps
// from VerifyRewrap, all on me's verified state. NewRewraps checks no
// state: VerifyRewrap does.
func NewRewraps(ver Version, g Grant, from *groupkey.Private, fromRewraps []Rewrap, to groupkey.Key, me *identity.Identity) ([]wire.Signed, error) {
	class, err := GroupKeyClass(ver.Tier)
	if err != nil {
		return nil, err
	}
	if me == nil || !me.Public().Valid() {
		return nil, fmt.Errorf("%w: bad identity", ErrMalformed)
	}
	if to.TeamID != ver.TeamID || to.GroupID != g.Group || to.Class != class || len(to.Public) != xwing.PublicKeySize {
		return nil, fmt.Errorf("%w: the new key is not of the grant's group", ErrMismatch)
	}
	if fk := from.Key(); to.Rekey <= fk.Rekey {
		return nil, fmt.Errorf("%w: re-wrap from rekey %d to %d", ErrMismatch, fk.Rekey, to.Rekey)
	}
	if n := len(g.Approvals); n == 0 || n > MaxShares {
		return nil, fmt.Errorf("%w: %d approvals", ErrOpen, n)
	}
	shares, err := groupShares(&ver, g, from, fromRewraps)
	if err != nil {
		return nil, err
	}
	defer wipeAll(shares)
	a, err := combine(shares)
	if err == nil {
		err = checkACommit(&ver, a)
	}
	if err != nil {
		e := &RewrapCorruptError{err: err}
		for _, app := range g.Approvals {
			e.Signers = append(e.Signers, app.Approver)
		}
		if !slices.Contains(e.Signers, ver.Author) {
			e.Signers = append(e.Signers, ver.Author)
		}
		for _, r := range fromRewraps {
			if !slices.Contains(e.Signers, r.Rewrapper) {
				e.Signers = append(e.Signers, r.Rewrapper)
			}
		}
		return nil, e
	}
	wipeA(a)
	out := make([]wire.Signed, 0, len(shares))
	for i, app := range g.Approvals {
		s, err := SealRewrap(ver, g, app.Approver, to, shares[i], me)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// RewrapCorruptError is NewRewraps' refusal of shares that do not match
// the version's commitment (it wraps ErrSharesCorrupt). Signers are the
// approvers whose shares were used, the version's author, and the
// re-wrappers of the re-wraps they were opened from, in that order,
// distinct: whose bytes went in, none of them blamed.
type RewrapCorruptError struct {
	Signers [][32]byte
	err     error
}

func (e *RewrapCorruptError) Error() string {
	return fmt.Sprintf("%v (shares signed by %d members)", e.err, len(e.Signers))
}

func (e *RewrapCorruptError) Unwrap() error { return e.err }

// SealRewrap seals one share of the group grant g (approver's) to the
// group key to as a re-wrap signed by me: NewRewraps' step, and its only
// production caller. Sealing needs no secret beyond to's public key, and
// the result is signed with the caller's own identity, so exporting it
// gives no one a power they lack. It checks nothing about the share: a
// wrong one shows only when the shares are combined and open the version
// (GroupGrantKey or NewRewraps: ErrSharesCorrupt, P6-15). Tests use it to
// play a member that re-wraps wrong shares.
func SealRewrap(ver Version, g Grant, approver [32]byte, to groupkey.Key, share []byte, me *identity.Identity) (wire.Signed, error) {
	if me == nil || !me.Public().Valid() {
		return wire.Signed{}, fmt.Errorf("%w: bad identity", ErrMalformed)
	}
	th := to.Hash()
	sealed, err := identity.SealTo(to.Public, rewrapInfo(&ver, g.ID, approver, to.Rekey, th), share)
	if err != nil {
		return wire.Signed{}, err
	}
	r := Rewrap{TeamID: ver.TeamID, GrantID: g.ID, ItemID: ver.ItemID, V: ver.V, Approver: approver,
		Group: g.Group, Rekey: to.Rekey, KeyHash: th, Rewrapper: wire.KeyID(me.Public().Sign), Sealed: sealed}
	return wire.Sign(me.Sign, DomainRewrap, r.Marshal()), nil
}

// VerifyRewrap checks a signed re-wrap of the group grant g to the key to
// against st: the domain and a strict body (ErrMalformed); a group grant
// whose group is live, and a key of that group above g's rekey and at most
// the group's (ErrNoGrant); the team (st's), grant id, item, version,
// group, rekey and key hash are g's and to's, and the approver is one of
// g's (ErrNoGrant); the signer is the Rewrapper (ErrMalformed), a current
// member of the group (ErrNotInGroup), and the signature verifies. It does
// not open the share: a corrupt one shows in OpenVersion as
// ErrSharesCorrupt, attributed to the Rewrapper (P2-17).
//
// g must come from ValidGrant and to from groupkey.VerifyKey, both on st.
func VerifyRewrap(st *teamlog.State, g Grant, to groupkey.Key, s wire.Signed) (Rewrap, error) {
	return verifyRewrap(st, g, to, s, false)
}

// VerifyOldRewrap is VerifyRewrap for a re-wrap to a key BELOW the group's
// current re-key count (T8-3): every binding is checked the same (team,
// grant, item, version, approver, group, rekey and key hash, the signer
// the Rewrapper), but the Rewrapper need not be a current member of the
// group (its signature is checked when it is still in the team). Nothing
// vouches for the share: the caller checks that the combined shares open
// the version (OpenVersion) where it holds W, and a corrupt one shows
// there as ErrSharesCorrupt, attributed to the Rewrapper.
func VerifyOldRewrap(st *teamlog.State, g Grant, to groupkey.Key, s wire.Signed) (Rewrap, error) {
	return verifyRewrap(st, g, to, s, true)
}

func verifyRewrap(st *teamlog.State, g Grant, to groupkey.Key, s wire.Signed, old bool) (Rewrap, error) {
	if st == nil || s.Domain != DomainRewrap {
		return Rewrap{}, fmt.Errorf("%w: re-wrap domain", ErrMalformed)
	}
	r, err := UnmarshalRewrap(s.Body)
	if err != nil {
		return Rewrap{}, err
	}
	if g.Group == ([16]byte{}) || len(g.Approvals) == 0 {
		return Rewrap{}, fmt.Errorf("%w: not a group grant", ErrNoGrant)
	}
	grp, ok := st.Group(g.Group)
	if !ok {
		return Rewrap{}, fmt.Errorf("%w: no live group %x", ErrNoGrant, g.Group)
	}
	if to.TeamID != st.TeamID || to.GroupID != g.Group || to.Rekey <= g.GroupRekey || to.Rekey > grp.Rekey {
		return Rewrap{}, fmt.Errorf("%w: key at rekey %d for a grant at %d, group at %d", ErrNoGrant, to.Rekey, g.GroupRekey, grp.Rekey)
	}
	if r.TeamID != st.TeamID || r.TeamID != g.Approvals[0].TeamID || r.GrantID != g.ID || r.ItemID != g.ItemID ||
		r.V != g.V || r.Group != g.Group || r.Rekey != to.Rekey || r.KeyHash != to.Hash() || !approverOf(g, r.Approver) {
		return Rewrap{}, fmt.Errorf("%w: the re-wrap is of another grant, key or approver", ErrNoGrant)
	}
	if s.Signer != r.Rewrapper {
		return Rewrap{}, fmt.Errorf("%w: re-wrap signed by someone other than its re-wrapper", ErrMalformed)
	}
	if old && to.Rekey >= grp.Rekey {
		return Rewrap{}, fmt.Errorf("%w: a re-wrap at the group's current rekey %d must be by a current member", ErrNotInGroup, grp.Rekey)
	}
	m, ok := st.Members[r.Rewrapper]
	if old && !ok {
		return r, nil // left the team: the bindings above and the open check vouch
	}
	if !ok || !old && !grp.Members[r.Rewrapper] {
		return Rewrap{}, fmt.Errorf("%w: re-wrapper %x", ErrNotInGroup, r.Rewrapper)
	}
	if err := s.Verify(m.Public.Sign); err != nil {
		return Rewrap{}, fmt.Errorf("%w: re-wrap: %w", ErrMalformed, err)
	}
	return r, nil
}

func approverOf(g Grant, id [32]byte) bool {
	for _, a := range g.Approvals {
		if a.Approver == id {
			return true
		}
	}
	return false
}

// GroupGrantKey rebuilds a_v from a validated group grant with gp, a
// member's opened group key (groupkey.OpenWrap of a verified key and
// wrap):
//
//   - with gp at g.GroupRekey, it must be the key g names (GroupKeyHash),
//     and it opens the approvals' shares; rewraps are not used;
//   - with gp above g.GroupRekey, it needs exactly one re-wrap per
//     approval (from VerifyRewrap), all at gp's rekey and key hash; a mix
//     of rekeys, a missing, extra or duplicate re-wrap is ErrOpen;
//   - below it, ErrOpen.
//
// Then it combines the shares as GrantKey does (combine, the same count
// checks) and checks a_v against ver.ACommit (ErrSharesCorrupt, a wiped).
// A personal grant is ErrOpen. The caller wipes the result.
func GroupGrantKey(ver Version, g Grant, gp *groupkey.Private, rewraps []Rewrap) ([]byte, error) {
	if _, err := GroupKeyClass(ver.Tier); err != nil {
		return nil, err
	}
	if g.Group == ([16]byte{}) {
		return nil, fmt.Errorf("%w: a personal grant", ErrOpen)
	}
	if err := checkCount(g); err != nil {
		return nil, err
	}
	shares, err := groupShares(&ver, g, gp, rewraps)
	if err != nil {
		return nil, err
	}
	defer wipeAll(shares)
	a, err := combine(shares)
	if err != nil {
		return nil, err
	}
	if err := checkACommit(&ver, a); err != nil {
		return nil, err
	}
	return a, nil
}

// groupShares opens the shares of the group grant g with p, in approval
// order: from the approvals when p is at g.GroupRekey (and is the key g
// names), or from exactly one re-wrap per approval at p's rekey and hash
// when p is above it. Anything else is ErrOpen. On error nothing opened is
// left unwiped.
func groupShares(ver *Version, g Grant, p *groupkey.Private, rewraps []Rewrap) ([][]byte, error) {
	k := p.Key() // the zero Key for nil
	if g.Group == ([16]byte{}) || k.GroupID != g.Group || k.TeamID != ver.TeamID {
		return nil, fmt.Errorf("%w: the key is not of the grant's group", ErrOpen)
	}
	kh := k.Hash()
	var by map[[32]byte]Rewrap
	switch {
	case k.Rekey == g.GroupRekey:
		if kh != g.GroupKeyHash {
			return nil, fmt.Errorf("%w: the key is not the one the grant names", ErrOpen)
		}
	case k.Rekey > g.GroupRekey:
		if len(rewraps) != len(g.Approvals) {
			return nil, fmt.Errorf("%w: %d re-wraps for %d approvals", ErrOpen, len(rewraps), len(g.Approvals))
		}
		by = make(map[[32]byte]Rewrap, len(rewraps))
		for _, r := range rewraps {
			if _, dup := by[r.Approver]; dup || r.TeamID != ver.TeamID || r.GrantID != g.ID || r.ItemID != ver.ItemID ||
				r.V != ver.V || r.Group != g.Group || r.Rekey != k.Rekey || r.KeyHash != kh {
				return nil, fmt.Errorf("%w: a re-wrap of another grant or key", ErrOpen)
			}
			by[r.Approver] = r
		}
	default:
		return nil, fmt.Errorf("%w: key at rekey %d, grant at %d", ErrOpen, k.Rekey, g.GroupRekey)
	}
	shares := make([][]byte, 0, len(g.Approvals))
	fail := func(err error) ([][]byte, error) {
		wipeAll(shares)
		return nil, err
	}
	for _, app := range g.Approvals {
		if app.GrantID != g.ID || app.Epoch != g.Epoch || app.Group != g.Group || app.TeamID != ver.TeamID ||
			app.ItemID != ver.ItemID || app.V != ver.V {
			return fail(fmt.Errorf("%w: an approval of another grant", ErrOpen))
		}
		var s []byte
		var err error
		if by == nil {
			s, err = p.Open(groupShareInfo(ver, g.ID, g.Group, app.Epoch, g.GroupRekey, g.GroupKeyHash), app.ShareToGrantee)
		} else if r, ok := by[app.Approver]; !ok {
			return fail(fmt.Errorf("%w: no re-wrap of an approval", ErrOpen))
		} else {
			s, err = p.Open(rewrapInfo(ver, g.ID, app.Approver, k.Rekey, kh), r.Sealed)
		}
		if err != nil {
			return fail(ErrOpen)
		}
		if len(s) != shamir.ShareSize || s[0] == 0 {
			secmem.Wipe(s)
			return fail(ErrOpen)
		}
		shares = append(shares, s)
	}
	return shares, nil
}

func wipeAll(bs [][]byte) {
	for _, b := range bs {
		secmem.Wipe(b)
	}
}
