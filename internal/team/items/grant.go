package items

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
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
)

// DefaultCeilings are the spec §6.5 defaults: standard until revoked (0),
// sensitive 7 days. ValidGrant never allows more than these, whatever map
// it is given.
var DefaultCeilings = map[Tier]time.Duration{TierStandard: 0 /*until revoked*/, TierSensitive: 7 * 24 * time.Hour}

// sensitiveMax is the fixed sensitive ceiling (spec §6.5: a policy may only
// shorten it). It is a constant so changing DefaultCeilings cannot lift it.
const sensitiveMax = 7 * 24 * time.Hour

const (
	approvalSize = 16 + 16 + 16 + 8 + 1 + 4 + maxScope + 32 + 8 + 8 + 4 + 1 + 4 + maxReason + 32 + 4 + shareSize
	requestSize  = 16 + 16 + 32 + 8 + 4 + maxReason
)

// Approval is one admin's signed approval (spec §6.4 step 2), signed under
// DomainApproval. NotBefore and NotAfter are Unix seconds; the window is
// [NotBefore, NotAfter). ShareToGrantee is a_v sealed to the grantee.
// TeamID, Tier and Scope repeat the version's, so an approval cannot be
// read against a version of another team, tier or scope.
type Approval struct {
	GrantID             [16]byte
	TeamID              [16]byte
	ItemID              [16]byte
	V                   uint64
	Tier                Tier
	Scope               string
	Grantee             [32]byte
	NotBefore, NotAfter int64
	Uses                uint32 // 0: unlimited until NotAfter (R33); else the server counts them
	Rights              uint8  /*1 use, 2 use+edit*/
	Reason              string
	Approver            [32]byte
	ShareToGrantee      []byte
}

// Request is a member's signed request for access, signed under
// DomainRequest.
type Request struct {
	RequestID [16]byte
	ItemID    [16]byte
	Requester [32]byte
	Want      time.Duration
	Reason    string
}

// Marshal is the canonical approval body.
func (a Approval) Marshal() []byte {
	var e wire.Enc
	e.Fixed(a.GrantID[:])
	e.Fixed(a.TeamID[:])
	e.Fixed(a.ItemID[:])
	e.U64(a.V)
	e.U8(uint8(a.Tier))
	e.String(a.Scope)
	e.Fixed(a.Grantee[:])
	e.U64(uint64(a.NotBefore))
	e.U64(uint64(a.NotAfter))
	e.U32(a.Uses)
	e.U8(a.Rights)
	e.String(a.Reason)
	e.Fixed(a.Approver[:])
	e.Bytes(a.ShareToGrantee)
	return e.Out()
}

// UnmarshalApproval strictly decodes an approval body: bounded, exact share
// size, a reason of valid text, no trailing bytes.
func UnmarshalApproval(b []byte) (Approval, error) {
	d := wire.NewDec(b, approvalSize)
	var a Approval
	copy(a.GrantID[:], d.Fixed(16))
	copy(a.TeamID[:], d.Fixed(16))
	copy(a.ItemID[:], d.Fixed(16))
	a.V = d.U64()
	a.Tier = Tier(d.U8())
	a.Scope = d.String(maxScope)
	copy(a.Grantee[:], d.Fixed(32))
	a.NotBefore = int64(d.U64())
	a.NotAfter = int64(d.U64())
	a.Uses = d.U32()
	a.Rights = d.U8()
	a.Reason = d.String(maxReason)
	copy(a.Approver[:], d.Fixed(32))
	a.ShareToGrantee = d.Bytes(shareSize)
	if err := d.Done(); err != nil {
		return Approval{}, fmt.Errorf("%w: approval: %w", ErrMalformed, err)
	}
	if len(a.ShareToGrantee) != shareSize || !validText(a.Reason, maxReason, true) || !validText(a.Scope, maxScope, false) {
		return Approval{}, fmt.Errorf("%w: approval fields", ErrMalformed)
	}
	return a, nil
}

// Marshal is the canonical request body; Want is in nanoseconds.
func (r Request) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.RequestID[:])
	e.Fixed(r.ItemID[:])
	e.Fixed(r.Requester[:])
	e.U64(uint64(r.Want))
	e.String(r.Reason)
	return e.Out()
}

// UnmarshalRequest strictly decodes a request body. Want must be positive.
func UnmarshalRequest(b []byte) (Request, error) {
	d := wire.NewDec(b, requestSize)
	var r Request
	copy(r.RequestID[:], d.Fixed(16))
	copy(r.ItemID[:], d.Fixed(16))
	copy(r.Requester[:], d.Fixed(32))
	r.Want = time.Duration(d.U64())
	r.Reason = d.String(maxReason)
	if err := d.Done(); err != nil {
		return Request{}, fmt.Errorf("%w: request: %w", ErrMalformed, err)
	}
	if r.Want <= 0 || !validText(r.Reason, maxReason, true) {
		return Request{}, fmt.Errorf("%w: request fields", ErrMalformed)
	}
	return r, nil
}

// NewRequest signs req as id (it sets Requester). Want must be positive and
// the reason valid text.
func NewRequest(id *identity.Identity, req Request) (wire.Signed, error) {
	if id == nil || !id.Public().Valid() {
		return wire.Signed{}, fmt.Errorf("%w: bad identity", ErrMalformed)
	}
	req.Requester = wire.KeyID(id.Public().Sign)
	if req.Want <= 0 || !validText(req.Reason, maxReason, true) {
		return wire.Signed{}, fmt.Errorf("%w: request fields", ErrMalformed)
	}
	return wire.Sign(id.Sign, DomainRequest, req.Marshal()), nil
}

// VerifyRequest checks a signed request against st (the state at the time
// of checking): the domain, the body, that the signer is the requester and
// a member, and the signature. Whether the requester may hold the item is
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
	return r, nil
}

// grantShareInfo binds the grantee's copy of a_v to the version context,
// the grant id and the grantee.
func grantShareInfo(ver *Version, grantID [16]byte, grantee [32]byte) string {
	return string(label(grantInfo, ver.context(), grantID[:], grantee[:]))
}

// Approve opens approver's own share of ver, seals a_v to grantee, and
// signs the approval under DomainApproval. It sets app's TeamID, ItemID, V,
// Tier, Scope, Grantee, Approver and ShareToGrantee; the caller sets GrantID, the
// window, Uses, Rights and Reason. a_v is wiped before return. It does not
// check the approval's validity: ValidGrant does, on every side.
func Approve(ver Version, approver *identity.Identity, grantee identity.Public, app Approval) (wire.Signed, error) {
	if err := checkTier(ver.Tier); err != nil {
		return wire.Signed{}, err
	}
	if !grantee.Valid() || !validText(app.Reason, maxReason, true) {
		return wire.Signed{}, fmt.Errorf("%w: bad grantee or reason", ErrMalformed)
	}
	a, err := ShareOf(ver, approver)
	if err != nil {
		return wire.Signed{}, err
	}
	defer secmem.Wipe(a)
	app.TeamID, app.ItemID, app.V, app.Tier, app.Scope = ver.TeamID, ver.ItemID, ver.V, ver.Tier, ver.Scope
	app.Grantee = wire.KeyID(grantee.Sign)
	app.Approver = wire.KeyID(approver.Public().Sign)
	if app.ShareToGrantee, err = identity.SealTo(grantee.Enc, grantShareInfo(&ver, app.GrantID, app.Grantee), a); err != nil {
		return wire.Signed{}, err
	}
	return wire.Sign(approver.Sign, DomainApproval, app.Marshal()), nil
}

// GranteeShare opens the grantee's copy of a_v from a validated approval.
// The caller wipes it.
func GranteeShare(ver Version, app Approval, id *identity.Identity) ([]byte, error) {
	if err := checkTier(ver.Tier); err != nil {
		return nil, err
	}
	if id == nil || !id.Public().Valid() || wire.KeyID(id.Public().Sign) != app.Grantee ||
		app.ItemID != ver.ItemID || app.V != ver.V {
		return nil, ErrOpen
	}
	a, err := id.Open(grantShareInfo(&ver, app.GrantID, app.Grantee), app.ShareToGrantee)
	if err != nil {
		return nil, ErrOpen
	}
	if len(a) != keySize {
		secmem.Wipe(a)
		return nil, ErrOpen
	}
	return a, nil
}

// ceilingFor is the effective ceiling for tier (0 = until revoked). A
// policy may shorten the defaults, never lengthen them: a missing, zero or
// longer sensitive ceiling is 7 days. A negative ceiling is refused.
func ceilingFor(tier Tier, ceiling map[Tier]time.Duration) (time.Duration, error) {
	c, ok := ceiling[tier]
	if c < 0 {
		return 0, fmt.Errorf("%w: negative ceiling", ErrCeiling)
	}
	if tier == TierSensitive && (!ok || c == 0 || c > sensitiveMax) {
		c = sensitiveMax
	}
	return c, nil
}

// ValidGrant checks a grant for ver with k = 1 (spec §6.3) against st, the
// team state at the time of checking, at the wall-clock time now. ceiling
// is the scope's policy (nil = DefaultCeilings); it can only shorten the
// defaults. The checks, in order:
//
//   - ver's tier is implemented (TierTop: ErrNotImplemented);
//   - exactly one approval (ErrNoGrant), under DomainApproval, well formed,
//     whose body names its signer as approver, signed by that member's key,
//     for ver's team, item, version, tier and scope, with rights use or use+edit (ErrNoGrant;
//     an approver unknown to st: ErrNotAdmin);
//   - the approver is not the grantee (ErrSelfApproval);
//   - the approver is an admin of ver.Scope: a scope admin or a team admin
//     (ErrNotAdmin);
//   - the grantee is a member of ver.Scope or an admin of it (ErrNotMember);
//   - NotBefore < NotAfter, NotBefore ≤ now < NotAfter (ErrExpired);
//     Uses 0 is unlimited within the window (R33), else the server counts
//     the releases;
//   - for sensitive, a reason that is not blank (ErrReasonRequired);
//   - NotAfter − NotBefore ≤ the tier ceiling (ErrCeiling).
//
// Revocation and counting uses are the server's (and the caller's) job.
func ValidGrant(st *teamlog.State, ver Version, apps []wire.Signed, now time.Time, ceiling map[Tier]time.Duration) (Approval, error) {
	if err := checkTier(ver.Tier); err != nil {
		return Approval{}, err
	}
	if ceiling == nil {
		ceiling = DefaultCeilings
	}
	if st == nil || len(apps) != 1 {
		return Approval{}, fmt.Errorf("%w: need exactly 1 approval, have %d", ErrNoGrant, len(apps))
	}
	if _, ok := st.Scopes[ver.Scope]; !ok || ver.TeamID != st.TeamID {
		return Approval{}, fmt.Errorf("%w: version is of another team or an unknown scope", ErrNoGrant)
	}
	s := apps[0]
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
	if !inScope(st, ver.Scope, app.Grantee) {
		return Approval{}, ErrNotMember
	}
	t := now.Unix()
	if app.NotBefore >= app.NotAfter || t < app.NotBefore || t >= app.NotAfter {
		return Approval{}, fmt.Errorf("%w: window", ErrExpired)
	}
	if ver.Tier == TierSensitive && strings.TrimSpace(app.Reason) == "" {
		return Approval{}, ErrReasonRequired
	}
	c, err := ceilingFor(ver.Tier, ceiling)
	if err != nil {
		return Approval{}, err
	}
	// NotAfter > NotBefore, so the unsigned difference is the exact span.
	span := uint64(app.NotAfter) - uint64(app.NotBefore)
	if c > 0 && span > uint64(c/time.Second) {
		return Approval{}, fmt.Errorf("%w: %d s over %v", ErrCeiling, span, c)
	}
	return app, nil
}
