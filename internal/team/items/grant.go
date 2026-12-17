package items

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/shamir"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Grant rights.
const (
	RightsUse  uint8 = 1
	RightsEdit uint8 = 2 // use + edit
)

var (
	ErrNoGrant        = errors.New("items: no valid grant")
	ErrExpired        = errors.New("items: grant outside its window or use count")
	ErrSelfApproval   = errors.New("items: an approver may not approve their own access")
	ErrCeiling        = errors.New("items: grant longer than the tier ceiling")
	ErrReasonRequired = errors.New("items: a reason is required for this tier")
	ErrNotMember      = errors.New("items: grantee is not in the item's scope")
	// ErrPending: a grant whose approvals are valid but fewer than it
	// needs (max of the policy k now and the epoch's K).
	ErrPending           = errors.New("items: the grant has fewer approvals than it needs")
	ErrDuplicateApprover = errors.New("items: two approvals of one grant by one approver")
	ErrMismatch          = errors.New("items: the approvals of one grant disagree")
	// ErrStuck: the (scope, tier) has fewer than k+1 admins and takes no
	// new approvals (§6.5, P2-7); existing grants keep working.
	ErrStuck = errors.New("items: too few admins to approve")
	// ErrEpochChanged: an approval names a share epoch that is no longer
	// the version's current complete one; rebuild it on the current epoch
	// (a pending grant of an older epoch counts as absent, PF-10).
	ErrEpochChanged = errors.New("items: the share epoch changed; approve again on the current one")
	// ErrApproverInGroup: an approver of a group grant is a member of the
	// group, on the state of the check (P3-6). An approver who joins the
	// group later ends the grant.
	ErrApproverInGroup = errors.New("items: an approver of a group grant may not be in the group")
	// ErrGroupNoApprovers: the scope has fewer admins outside the group
	// than a group grant needs (P3-15).
	ErrGroupNoApprovers = errors.New("items: too few admins outside the group to approve")
	// ErrNotInGroup: the requester or re-wrapper is not a current member
	// of a live group.
	ErrNotInGroup = errors.New("items: not a member of the group")
)

// grantIDLabel prefixes the GrantID derivation (P2-10).
const grantIDLabel = "coffer team grant id\x00"

const (
	approvalSize = 16 + 16 + 16 + 16 + 8 + 1 + 4 + maxScope + 32 + 4 + 1 + 32 + 8 + 8 + 4 + 1 + 16 + 4 + 32 + 4 + maxReasonC + 32 + 4 + shareSize
	requestSize  = 16 + 16 + 16 + 32 + 8 + 4 + maxReasonC

	// MaxSignedRequest and MaxSignedApproval are the largest encoded
	// wire.Signed of a request and an approval body (their reason at
	// maxReason bytes, the approval's scope at maxScope). proto's body caps
	// must hold them.
	MaxSignedRequest  = 1 + 32 + 4 + len(DomainRequest) + 4 + requestSize + 4 + 64
	MaxSignedApproval = 1 + 32 + 4 + len(DomainApproval) + 4 + approvalSize + 4 + 64
)

// Approval is one admin's signed approval (spec §6.4 step 2), signed under
// DomainApproval. A grant is one or more approvals under one GrantID
// (P2-5). NotBefore and NotAfter are Unix seconds; the window is
// [NotBefore, NotAfter). ShareToGrantee is the approver's 33-byte share
// (x ‖ y) of epoch Epoch sealed to the grantee.
// TeamID, Tier and Scope repeat the version's, so an approval cannot be
// read against a version of another team, tier or scope. GrantID is
// GrantIDFor(TeamID, RequestID, ItemID, Grantee, V) (P2-10). Epoch, K and
// DefHash name the share definition the share is of (P2-15). ReasonC is
// the reason encrypted to the grantee and the scope's admins (reason.go).
//
// A group approval (plan 3) has a non-zero Group: the grant is to every
// member of that group, Grantee is still the requester's key id, and
// ShareToGrantee is sealed to the group key of re-key count GroupRekey
// whose groupkey.Key.Hash is GroupKeyHash (ApproveGroup). A personal
// approval has the zero Group, GroupRekey and GroupKeyHash.
type Approval struct {
	GrantID             [16]byte
	RequestID           [16]byte
	TeamID              [16]byte
	ItemID              [16]byte
	V                   uint64
	Tier                Tier
	Scope               string
	Grantee             [32]byte
	Epoch               uint32
	K                   uint8
	DefHash             [32]byte
	NotBefore, NotAfter int64
	Uses                uint32 // 0: unlimited until NotAfter (R33); else the server counts them
	Rights              uint8  /*1 use, 2 use+edit*/
	Group               [16]byte
	GroupRekey          uint32
	GroupKeyHash        [32]byte
	ReasonC             []byte // SealReason output under ReasonContext(); empty: no reason
	Approver            [32]byte
	ShareToGrantee      []byte
}

// Request is a member's signed request for access, signed under
// DomainRequest. ReasonC is the reason encrypted to the admins who may
// approve it (reason.go). Group is the zero id for a personal request, or
// the group the request is for (P3-6): the requester must be in it.
type Request struct {
	RequestID [16]byte
	ItemID    [16]byte
	Group     [16]byte
	Requester [32]byte
	Want      time.Duration
	ReasonC   []byte // SealReason output under ReasonContext(team); empty: no reason
}

// ReasonContext is the context the request's reason is sealed under: the
// team, request id, requester and item.
func (r Request) ReasonContext(teamID [16]byte) []byte {
	return ReasonContext(DomainRequest, teamID, r.RequestID, r.Requester, r.ItemID, [32]byte{}, 0)
}

// ReasonContext is the context the approval's reason is sealed under: the
// team, grant id, approver, item, grantee and version.
func (a Approval) ReasonContext() []byte {
	return ReasonContext(DomainApproval, a.TeamID, a.GrantID, a.Approver, a.ItemID, a.Grantee, a.V)
}

// Marshal is the canonical approval body.
func (a Approval) Marshal() []byte {
	var e wire.Enc
	e.Fixed(a.GrantID[:])
	e.Fixed(a.RequestID[:])
	e.Fixed(a.TeamID[:])
	e.Fixed(a.ItemID[:])
	e.U64(a.V)
	e.U8(uint8(a.Tier))
	e.String(a.Scope)
	e.Fixed(a.Grantee[:])
	e.U32(a.Epoch)
	e.U8(a.K)
	e.Fixed(a.DefHash[:])
	e.U64(uint64(a.NotBefore))
	e.U64(uint64(a.NotAfter))
	e.U32(a.Uses)
	e.U8(a.Rights)
	e.Fixed(a.Group[:])
	e.U32(a.GroupRekey)
	e.Fixed(a.GroupKeyHash[:])
	e.Bytes(a.ReasonC)
	e.Fixed(a.Approver[:])
	e.Bytes(a.ShareToGrantee)
	return e.Out()
}

// UnmarshalApproval strictly decodes an approval body: bounded, exact share
// size, a well-formed reason ciphertext, no trailing bytes.
func UnmarshalApproval(b []byte) (Approval, error) {
	d := wire.NewDec(b, approvalSize)
	var a Approval
	copy(a.GrantID[:], d.Fixed(16))
	copy(a.RequestID[:], d.Fixed(16))
	copy(a.TeamID[:], d.Fixed(16))
	copy(a.ItemID[:], d.Fixed(16))
	a.V = d.U64()
	a.Tier = Tier(d.U8())
	a.Scope = d.String(maxScope)
	copy(a.Grantee[:], d.Fixed(32))
	a.Epoch = d.U32()
	a.K = d.U8()
	copy(a.DefHash[:], d.Fixed(32))
	a.NotBefore = int64(d.U64())
	a.NotAfter = int64(d.U64())
	a.Uses = d.U32()
	a.Rights = d.U8()
	copy(a.Group[:], d.Fixed(16))
	a.GroupRekey = d.U32()
	copy(a.GroupKeyHash[:], d.Fixed(32))
	a.ReasonC = d.Bytes(maxReasonC)
	copy(a.Approver[:], d.Fixed(32))
	a.ShareToGrantee = d.Bytes(shareSize)
	if err := d.Done(); err != nil {
		return Approval{}, fmt.Errorf("%w: approval: %w", ErrMalformed, err)
	}
	if len(a.ShareToGrantee) != shareSize || !validReasonC(a.ReasonC) || !validText(a.Scope, maxScope, false) {
		return Approval{}, fmt.Errorf("%w: approval fields", ErrMalformed)
	}
	return a, nil
}

// Marshal is the canonical request body; Want is in nanoseconds.
func (r Request) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.RequestID[:])
	e.Fixed(r.ItemID[:])
	e.Fixed(r.Group[:])
	e.Fixed(r.Requester[:])
	e.U64(uint64(r.Want))
	e.Bytes(r.ReasonC)
	return e.Out()
}

// UnmarshalRequest strictly decodes a request body. Want must be positive.
func UnmarshalRequest(b []byte) (Request, error) {
	d := wire.NewDec(b, requestSize)
	var r Request
	copy(r.RequestID[:], d.Fixed(16))
	copy(r.ItemID[:], d.Fixed(16))
	copy(r.Group[:], d.Fixed(16))
	copy(r.Requester[:], d.Fixed(32))
	r.Want = time.Duration(d.U64())
	r.ReasonC = d.Bytes(maxReasonC)
	if err := d.Done(); err != nil {
		return Request{}, fmt.Errorf("%w: request: %w", ErrMalformed, err)
	}
	if r.Want <= 0 || !validReasonC(r.ReasonC) {
		return Request{}, fmt.Errorf("%w: request fields", ErrMalformed)
	}
	return r, nil
}

// NewRequest signs req as id (it sets Requester). Want must be positive;
// req.ReasonC is empty or a SealRequestReason output sealed for id (a
// reason sealed for another requester does not open: its context binds
// the requester).
func NewRequest(id *identity.Identity, req Request) (wire.Signed, error) {
	if id == nil || !id.Public().Valid() {
		return wire.Signed{}, fmt.Errorf("%w: bad identity", ErrMalformed)
	}
	req.Requester = wire.KeyID(id.Public().Sign)
	if req.Want <= 0 || !validReasonC(req.ReasonC) {
		return wire.Signed{}, fmt.Errorf("%w: request fields", ErrMalformed)
	}
	return wire.Sign(id.Sign, DomainRequest, req.Marshal()), nil
}

// VerifyRequest checks a signed request against st (the state at the time
// of checking): the domain, the body, that the signer is the requester and
// a member, and the signature; for a non-zero Group, that the group is live
// and the requester a member of it (ErrNotInGroup). Whether the requester
// may hold the item, and whether the group's scope is the item's, are
// decided when a grant is checked (ValidGrant).
func VerifyRequest(st *teamlog.State, s wire.Signed) (Request, error) {
	if st == nil || s.Domain != DomainRequest {
		return Request{}, fmt.Errorf("%w: request domain", ErrMalformed)
	}
	r, err := UnmarshalRequest(s.Body)
	if err != nil {
		return Request{}, err
	}
	m, ok := st.Members[r.Requester]
	if !ok || s.Signer != r.Requester {
		return Request{}, fmt.Errorf("%w: requester is not the signer or not a member", ErrNotMember)
	}
	if err := s.Verify(m.Public.Sign); err != nil {
		return Request{}, fmt.Errorf("%w: request: %w", ErrMalformed, err)
	}
	if r.Group != ([16]byte{}) && !st.InGroup(r.Group, r.Requester) {
		return Request{}, fmt.Errorf("%w: requester of group %x", ErrNotInGroup, r.Group)
	}
	return r, nil
}

// GrantIDFor is the id of the grant answering request requestID of
// requester for version v of item (P2-10): SHA-256("coffer team grant
// id\x00" ‖ team ‖ requestID ‖ item ‖ requester ‖ U64(v))[:16]. Every
// approver of one request computes the same id.
func GrantIDFor(teamID, requestID, itemID [16]byte, requester [32]byte, v uint64) [16]byte {
	var e wire.Enc
	e.Fixed([]byte(grantIDLabel))
	e.Fixed(teamID[:])
	e.Fixed(requestID[:])
	e.Fixed(itemID[:])
	e.Fixed(requester[:])
	e.U64(v)
	h := sha256.Sum256(e.Out())
	return [16]byte(h[:16])
}

// grantShareInfo binds the grantee's copy of an approver's share to the
// version context, the grant id, the grantee and the share's epoch:
// label(grantInfo, ctx, grantID, grantee, U32(epoch)).
func grantShareInfo(ver *Version, grantID [16]byte, grantee [32]byte, epoch uint32) string {
	return string(label(grantInfo, ver.context(), grantID[:], grantee[:], u32(epoch)))
}

// Approve opens approver's own share of ver from rec, a record of def
// (ShareOf), seals that 33-byte share (x ‖ y) to grantee, and signs the
// approval under DomainApproval. It sets app's TeamID, ItemID, V, Tier,
// Scope, Grantee, Approver and ShareToGrantee; GrantID =
// GrantIDFor(team, app.RequestID, item, grantee, V); and Epoch, K and
// DefHash from def. The caller sets RequestID, the window, Uses, Rights
// and ReasonC (SealApprovalReason for this version, request, approver and
// grantee: a reason sealed for others does not open). The share is wiped
// before return. It does not check the approval's validity: ValidGrant
// does, on every side.
func Approve(ver Version, def ShareDef, rec ShareRecord, approver *identity.Identity, grantee identity.Public, app Approval) (wire.Signed, error) {
	if err := checkTier(ver.Tier); err != nil {
		return wire.Signed{}, err
	}
	if !grantee.Valid() || !validReasonC(app.ReasonC) {
		return wire.Signed{}, fmt.Errorf("%w: bad grantee or reason", ErrMalformed)
	}
	share, err := ShareOf(ver, def, rec, approver)
	if err != nil {
		return wire.Signed{}, err
	}
	defer secmem.Wipe(share)
	app.TeamID, app.ItemID, app.V, app.Tier, app.Scope = ver.TeamID, ver.ItemID, ver.V, ver.Tier, ver.Scope
	app.Grantee = wire.KeyID(grantee.Sign)
	app.Approver = wire.KeyID(approver.Public().Sign)
	app.GrantID = GrantIDFor(ver.TeamID, app.RequestID, ver.ItemID, app.Grantee, ver.V)
	app.Epoch, app.K, app.DefHash = def.Epoch, def.K, def.Hash()
	app.Group, app.GroupRekey, app.GroupKeyHash = [16]byte{}, 0, [32]byte{} // personal (ApproveGroup for a group)
	if app.ShareToGrantee, err = identity.SealTo(grantee.Enc, grantShareInfo(&ver, app.GrantID, app.Grantee, app.Epoch), share); err != nil {
		return wire.Signed{}, err
	}
	return wire.Sign(approver.Sign, DomainApproval, app.Marshal()), nil
}

// GranteeShare opens the 33-byte share (x ‖ y) an approver sealed to the
// grantee in a validated personal approval (a group approval: ErrOpen).
// The caller wipes it.
func GranteeShare(ver Version, app Approval, id *identity.Identity) ([]byte, error) {
	if err := checkTier(ver.Tier); err != nil {
		return nil, err
	}
	if id == nil || !id.Public().Valid() || wire.KeyID(id.Public().Sign) != app.Grantee || app.Group != ([16]byte{}) ||
		app.TeamID != ver.TeamID || app.ItemID != ver.ItemID || app.V != ver.V {
		return nil, ErrOpen
	}
	share, err := id.Open(grantShareInfo(&ver, app.GrantID, app.Grantee, app.Epoch), app.ShareToGrantee)
	if err != nil {
		return nil, ErrOpen
	}
	if len(share) != shamir.ShareSize || share[0] == 0 {
		secmem.Wipe(share)
		return nil, ErrOpen
	}
	return share, nil
}

// Grant is a set of approvals under one grant id that ValidGrant or
// ValidPending accepted (P2-5). Every field but NotAfter, Need and
// Approvals is the approvals' common value. NotAfter is the earliest of
// their NotAfters. Need is the number of approvals the grant needs:
// max(policy k now, K). A group grant has a non-zero Group (GroupGrantKey
// opens it); a personal one the zero Group, GroupRekey and GroupKeyHash
// (GrantKey opens it).
type Grant struct {
	ID, RequestID, ItemID [16]byte
	V                     uint64
	Tier                  Tier
	Scope                 string
	Grantee               [32]byte
	Epoch                 uint32
	K                     uint8
	DefHash               [32]byte
	NotBefore, NotAfter   int64
	Uses                  uint32
	Rights                uint8
	Group                 [16]byte
	GroupRekey            uint32
	GroupKeyHash          [32]byte
	Need                  int
	Approvals             []Approval
}

// GrantKey rebuilds a_v for the grantee id from a validated personal
// grant: it opens every approval's share (GranteeShare) and combines them
// all (combine, P2-20), wiping the shares. It and GroupGrantKey are the
// only code that combines shares into a_v. A group grant (non-zero Group)
// is refused (ErrOpen): GroupGrantKey opens those. A grant with fewer
// approvals than its K or Need, or more than MaxShares, is refused
// (ErrOpen) before anything is opened. A wrong share shows as
// ErrSharesCorrupt, here: when two shares have one x, or when the
// combined a_v does not match ver.ACommit (checkACommit, P6-15; a is
// wiped), so a client checks the shares before it fetches W. The caller
// wipes the result.
func GrantKey(ver Version, g Grant, id *identity.Identity) ([]byte, error) {
	if g.Group != ([16]byte{}) {
		return nil, fmt.Errorf("%w: a group grant", ErrOpen)
	}
	if err := checkCount(g); err != nil {
		return nil, err
	}
	shares := make([][]byte, 0, len(g.Approvals))
	defer func() {
		for _, s := range shares {
			secmem.Wipe(s)
		}
	}()
	for _, app := range g.Approvals {
		if app.GrantID != g.ID || app.Epoch != g.Epoch {
			return nil, ErrOpen
		}
		s, err := GranteeShare(ver, app, id)
		if err != nil {
			return nil, err
		}
		shares = append(shares, s)
	}
	a, err := combine(shares)
	if err != nil {
		return nil, err
	}
	if err := checkACommit(&ver, a); err != nil {
		return nil, err
	}
	return a, nil
}

// checkCount refuses (ErrOpen) a grant with fewer approvals than its K or
// Need, or more than MaxShares.
func checkCount(g Grant) error {
	n := len(g.Approvals)
	if g.K == 0 || n < int(g.K) || n < g.Need || n > MaxShares {
		return fmt.Errorf("%w: %d approvals of a grant that needs %d", ErrOpen, n, max(int(g.K), g.Need))
	}
	return nil
}

// combine rebuilds a_v from shares (shamir.Combine), reporting a failure
// as ErrSharesCorrupt (P2-20: two shares of one x mean a wrong share). Its
// only callers are GrantKey, GroupGrantKey and the check inside
// NewRewraps (PF3-8, P6-15); the caller wipes the shares and the result.
func combine(shares [][]byte) ([]byte, error) {
	a, err := shamir.Combine(shares)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSharesCorrupt, err)
	}
	return a, nil
}

// CheckApprovable refuses a new approval in (scope, tier) on st: top is
// not implemented (ErrNotImplemented), an unknown tier is ErrTier, a scope
// that does not exist is ErrNoGrant, and a tier with fewer than k+1
// admins is stuck (ErrStuck, P2-7).
func CheckApprovable(st *teamlog.State, scope string, tier Tier) error {
	if err := checkTier(tier); err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("%w: no state", ErrNoGrant)
	}
	if _, ok := st.Scopes[scope]; !ok {
		return fmt.Errorf("%w: no scope %q", ErrNoGrant, scope)
	}
	if !st.Approvable(scope, uint8(tier)) {
		return fmt.Errorf("%w: %s has %d admins, and approving needs k+1 = %d", ErrStuck, scope,
			len(st.ScopeAdmins(scope)), int(st.Policy(scope, uint8(tier)).K)+1)
	}
	return nil
}

// ValidGrant checks a complete grant for ver (spec §6.3) against st, the
// team state at the time of checking, at the wall-clock time now: every
// check of ValidPending, and then at least Need = max(policy k now, the
// approvals' K) approvals (ErrPending with fewer). Raising k therefore
// stops grants with fewer approvals (P2-15).
//
// ValidGrant alone is not enough to release W: the K it uses is the
// approvals' claim. A caller that releases W (the server) must also check
// the grant with CheckGrantDef against its own stored definition of the
// grant's share epoch, one that completed (so K, the holders and the
// definition hash are the record's, not the approvals'), as
// server.validGrantOn does. The server releases W only for a grant that
// passes both.
func ValidGrant(st *teamlog.State, ver Version, apps []wire.Signed, now time.Time) (Grant, error) {
	g, err := ValidPending(st, ver, apps, now)
	if err != nil {
		return Grant{}, err
	}
	if len(g.Approvals) < g.Need {
		return Grant{}, fmt.Errorf("%w: %d of %d approvals", ErrPending, len(g.Approvals), g.Need)
	}
	return g, nil
}

// ValidPending checks the approvals of a grant for ver that may still be
// incomplete (1 ≤ len(apps), any count up to MaxShares), against st at
// now, with the policy of (ver.Scope, ver.Tier) on st. The checks, in
// order:
//
//   - ver's tier is implemented (TierTop: ErrNotImplemented);
//   - 1 to MaxShares approvals, for a version of st's team in a scope that
//     exists (ErrNoGrant).
//
// Then for each approval:
//
//   - under DomainApproval, well formed, whose body names its signer as
//     approver, signed by that member's key, for ver's team, item,
//     version, tier and scope, with rights use or use+edit (ErrNoGrant;
//     an approver unknown to st: ErrNotAdmin);
//   - the approver is not the grantee (ErrSelfApproval);
//   - the approver is an admin of ver.Scope: a scope admin or a team admin
//     (ErrNotAdmin);
//   - a personal approval (zero Group): the grantee is a member of
//     ver.Scope or an admin of it (ErrNotMember), and GroupRekey and
//     GroupKeyHash are zero (ErrNoGrant);
//   - a group approval: the group is live and of ver.Scope, the tier has a
//     group key class (GroupKeyClass), the rights are use only, the key
//     hash is non-zero and GroupRekey is at most the group's (ErrNoGrant);
//     and the approver is not in the group (ErrApproverInGroup). The
//     grantee (the requester) is not checked: it was a member of the group
//     at the first approval and need not stay one (P3-6, PF3-4);
//   - GrantID = GrantIDFor(team, RequestID, item, grantee, V), and
//     1 ≤ K ≤ MaxShares (ErrNoGrant);
//   - NotBefore < NotAfter (ErrExpired);
//   - a reason when the policy requires one (ErrReasonRequired). The
//     reason is encrypted (ReasonC), so this checks only that one is
//     present; a blank reason is refused where it is sealed (SealReason)
//     and where it is opened;
//   - its own NotAfter − NotBefore ≤ the policy ceiling (ErrCeiling). A
//     sensitive ceiling is never over 7 days, whatever st holds.
//
// Then across the approvals:
//
//   - distinct approvers (ErrDuplicateApprover);
//   - every field but Approver, ShareToGrantee, ReasonC and NotAfter equal
//     to the first approval's (ErrMismatch), Group, GroupRekey and
//     GroupKeyHash included;
//   - NotBefore ≤ now < the earliest NotAfter (ErrExpired). Uses 0 is
//     unlimited within the window (R33), else the server counts the
//     releases.
//
// Whether the tier is stuck is not checked: existing grants keep working
// (P2-7); CheckApprovable gates new approvals. Revocation and counting
// uses are the server's (and the caller's) job.
func ValidPending(st *teamlog.State, ver Version, apps []wire.Signed, now time.Time) (Grant, error) {
	if err := checkTier(ver.Tier); err != nil {
		return Grant{}, err
	}
	if st == nil || len(apps) == 0 || len(apps) > MaxShares {
		return Grant{}, fmt.Errorf("%w: need 1 to %d approvals, have %d", ErrNoGrant, MaxShares, len(apps))
	}
	if _, ok := st.Scopes[ver.Scope]; !ok || ver.TeamID != st.TeamID {
		return Grant{}, fmt.Errorf("%w: version is of another team or an unknown scope", ErrNoGrant)
	}
	pol := st.Policy(ver.Scope, uint8(ver.Tier))
	ceiling := pol.Ceiling
	if ver.Tier == TierSensitive && (ceiling == 0 || ceiling > teamlog.SensitiveMaxCeiling) {
		ceiling = teamlog.SensitiveMaxCeiling
	}
	list := make([]Approval, 0, len(apps))
	for _, s := range apps {
		app, err := checkApproval(st, ver, s, pol, ceiling)
		if err != nil {
			return Grant{}, err
		}
		list = append(list, app)
	}
	f := list[0]
	g := Grant{ID: f.GrantID, RequestID: f.RequestID, ItemID: f.ItemID, V: f.V, Tier: f.Tier, Scope: f.Scope,
		Grantee: f.Grantee, Epoch: f.Epoch, K: f.K, DefHash: f.DefHash, NotBefore: f.NotBefore, NotAfter: f.NotAfter,
		Uses: f.Uses, Rights: f.Rights, Group: f.Group, GroupRekey: f.GroupRekey, GroupKeyHash: f.GroupKeyHash,
		Need: max(int(pol.K), int(f.K)), Approvals: list}
	common := commonPart(f)
	seen := make(map[[32]byte]bool, len(list))
	for _, app := range list {
		if seen[app.Approver] {
			return Grant{}, ErrDuplicateApprover
		}
		seen[app.Approver] = true
		if !bytes.Equal(commonPart(app), common) {
			return Grant{}, fmt.Errorf("%w: approvals of grant %x", ErrMismatch, g.ID)
		}
		g.NotAfter = min(g.NotAfter, app.NotAfter)
	}
	if t := now.Unix(); t < g.NotBefore || t >= g.NotAfter {
		return Grant{}, fmt.Errorf("%w: window", ErrExpired)
	}
	return g, nil
}

// CheckGrantDef binds a grant ValidGrant or ValidPending accepted to def,
// the trusted share definition of ver's epoch that the caller holds (the
// server's stored definition, which AcceptVersion or the re-share checks
// verified): def must be of ver (team, item, V and VersionHash), and the
// grant's Epoch, K and DefHash must be def's (ErrMismatch). The approvals
// agree on those fields (ValidPending), so this binds every one of them.
// Need = max(policy k, K) then uses the definition's real K, not a claim
// of the approvals: a grant claiming K 1 under a K 2 definition is
// refused here, and so never releases W.
func CheckGrantDef(ver Version, def ShareDef, g Grant) error {
	if def.TeamID != ver.TeamID || def.ItemID != ver.ItemID || def.V != ver.V || def.VersionHash != versionHashOf(ver.Marshal()) {
		return fmt.Errorf("%w: the share definition is not of this version", ErrMismatch)
	}
	if g.ItemID != ver.ItemID || g.V != ver.V || g.Epoch != def.Epoch || g.K != def.K || g.DefHash != def.Hash() {
		return fmt.Errorf("%w: the grant names epoch %d, K %d, not the definition's epoch %d, K %d", ErrMismatch, g.Epoch, g.K, def.Epoch, def.K)
	}
	if g.Need < int(def.K) || len(g.Approvals) == 0 {
		return fmt.Errorf("%w: the grant needs %d approvals", ErrMismatch, def.K)
	}
	return nil
}

// commonPart is the encoding of the fields every approval of one grant
// shares: all but Approver, ShareToGrantee, ReasonC and NotAfter.
func commonPart(a Approval) []byte {
	a.Approver, a.ShareToGrantee, a.ReasonC, a.NotAfter = [32]byte{}, nil, nil, 0
	return a.Marshal()
}

// checkApproval is ValidPending's check of one approval, with the policy
// pol of ver's (scope, tier) and its effective ceiling in seconds (0 =
// until revoked).
func checkApproval(st *teamlog.State, ver Version, s wire.Signed, pol teamlog.Policy, ceiling uint64) (Approval, error) {
	if s.Domain != DomainApproval {
		return Approval{}, fmt.Errorf("%w: domain %q", ErrNoGrant, s.Domain)
	}
	app, err := UnmarshalApproval(s.Body)
	if err != nil {
		return Approval{}, fmt.Errorf("%w: %w", ErrNoGrant, err)
	}
	if app.Approver != s.Signer {
		return Approval{}, fmt.Errorf("%w: approver is not the signer", ErrNoGrant)
	}
	m, ok := st.Members[app.Approver]
	if !ok {
		return Approval{}, fmt.Errorf("%w: approver is not a member", ErrNotAdmin)
	}
	if err := s.Verify(m.Public.Sign); err != nil {
		return Approval{}, fmt.Errorf("%w: %w", ErrNoGrant, err)
	}
	if app.TeamID != ver.TeamID || app.ItemID != ver.ItemID || app.V != ver.V || app.Tier != ver.Tier || app.Scope != ver.Scope {
		return Approval{}, fmt.Errorf("%w: approval is for another team, item, version, tier or scope", ErrNoGrant)
	}
	if app.Rights != RightsUse && app.Rights != RightsEdit {
		return Approval{}, fmt.Errorf("%w: rights %d", ErrNoGrant, app.Rights)
	}
	if app.Grantee == app.Approver {
		return Approval{}, ErrSelfApproval
	}
	if !isScopeAdmin(st, ver.Scope, app.Approver) {
		return Approval{}, fmt.Errorf("%w: approver", ErrNotAdmin)
	}
	if app.Group == ([16]byte{}) {
		if app.GroupRekey != 0 || app.GroupKeyHash != ([32]byte{}) {
			return Approval{}, fmt.Errorf("%w: a personal approval names a group key", ErrNoGrant)
		}
		if !inScope(st, ver.Scope, app.Grantee) {
			return Approval{}, ErrNotMember
		}
	} else if err := checkGroupApproval(st, ver, app); err != nil {
		return Approval{}, err
	}
	if app.GrantID != GrantIDFor(app.TeamID, app.RequestID, app.ItemID, app.Grantee, app.V) {
		return Approval{}, fmt.Errorf("%w: grant id is not the request's", ErrNoGrant)
	}
	if app.K == 0 || app.K > MaxShares {
		return Approval{}, fmt.Errorf("%w: K %d", ErrNoGrant, app.K)
	}
	if app.NotBefore >= app.NotAfter {
		return Approval{}, fmt.Errorf("%w: window", ErrExpired)
	}
	if pol.ReasonRequired && len(app.ReasonC) == 0 {
		return Approval{}, ErrReasonRequired
	}
	// NotAfter > NotBefore, so the unsigned difference is the exact span.
	if span := uint64(app.NotAfter) - uint64(app.NotBefore); ceiling > 0 && span > ceiling {
		return Approval{}, fmt.Errorf("%w: %d s over %d s", ErrCeiling, span, ceiling)
	}
	return app, nil
}
