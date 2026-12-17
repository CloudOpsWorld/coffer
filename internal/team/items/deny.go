package items

import (
	"fmt"
	"slices"

	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// DomainDeny is the signature domain of an admin's denial of an access
// request (P6-11).
const DomainDeny = "item/deny"

const denySize = 16 + 16 + 16 + 4 + maxScope + 32

// MaxSignedDeny is the largest encoded wire.Signed of a Deny (its scope at
// maxScope bytes); proto.MaxBodyDeny must hold it.
const MaxSignedDeny = 1 + 32 + 4 + len(DomainDeny) + 4 + denySize + 4 + 64

// Deny is an admin's denial of access request RequestID of Requester for
// ItemID, an item of Scope, signed by the admin under DomainDeny
// (P6-11). The server records it and counts it for the after-denial rule;
// the requester is never told.
type Deny struct {
	TeamID, RequestID, ItemID [16]byte
	Scope                     string
	Requester                 [32]byte
}

// Marshal is team[16] ‖ request[16] ‖ item[16] ‖ Bytes(scope) ‖
// requester[32].
func (d Deny) Marshal() []byte {
	var e wire.Enc
	e.Fixed(d.TeamID[:])
	e.Fixed(d.RequestID[:])
	e.Fixed(d.ItemID[:])
	e.String(d.Scope)
	e.Fixed(d.Requester[:])
	return e.Out()
}

// UnmarshalDeny strictly decodes a Deny: a scope of 1 to maxScope bytes.
func UnmarshalDeny(b []byte) (Deny, error) {
	dec := wire.NewDec(b, denySize)
	var d Deny
	copy(d.TeamID[:], dec.Fixed(16))
	copy(d.RequestID[:], dec.Fixed(16))
	copy(d.ItemID[:], dec.Fixed(16))
	d.Scope = string(dec.Bytes(maxScope))
	copy(d.Requester[:], dec.Fixed(32))
	if err := dec.Done(); err != nil {
		return Deny{}, fmt.Errorf("%w: deny: %w", ErrMalformed, err)
	}
	if d.Scope == "" {
		return Deny{}, fmt.Errorf("%w: deny: no scope", ErrMalformed)
	}
	return d, nil
}

// NewDeny signs d as id.
func NewDeny(id *identity.Identity, d Deny) (wire.Signed, error) {
	if id == nil || !id.Public().Valid() {
		return wire.Signed{}, fmt.Errorf("%w: bad identity", ErrMalformed)
	}
	if _, err := UnmarshalDeny(d.Marshal()); err != nil {
		return wire.Signed{}, err
	}
	return wire.Sign(id.Sign, DomainDeny, d.Marshal()), nil
}

// VerifyDeny checks a signed deny against st: the domain, the body, this
// team, and that the signer is an admin of the deny's Scope on st (a
// scope admin or a team admin, a member) whose signature verifies
// (ErrNotAdmin otherwise). Whether the request exists, and is for an item
// of that scope, is the server's check.
func VerifyDeny(st *teamlog.State, s wire.Signed) (Deny, error) {
	if st == nil || s.Domain != DomainDeny {
		return Deny{}, fmt.Errorf("%w: deny domain", ErrMalformed)
	}
	d, err := UnmarshalDeny(s.Body)
	if err != nil {
		return Deny{}, err
	}
	if d.TeamID != st.TeamID {
		return Deny{}, fmt.Errorf("%w: deny of another team", ErrMalformed)
	}
	m, ok := st.Members[s.Signer]
	if !ok || !slices.Contains(st.ScopeAdmins(d.Scope), s.Signer) {
		return Deny{}, fmt.Errorf("%w: deny signer of scope %q", ErrNotAdmin, d.Scope)
	}
	if err := s.Verify(m.Public.Sign); err != nil {
		return Deny{}, fmt.Errorf("%w: deny: %w", ErrMalformed, err)
	}
	return d, nil
}
