package items

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Reasons of requests and approvals are encrypted to their recipients
// (spec §10.1; ruling R40a). The signed body carries only
//
//	ReasonC = commit ‖ nonce ‖ AES-256-GCM(k, reason, AAD = ReasonContext)
//	commit  = HMAC-SHA-256(k, "coffer team reason commit\x00" ‖ ReasonContext)
//
// under a fresh random 32-byte k. k is sealed to each recipient with
// identity.SealTo (X-Wing) in an Envelope that travels next to the signed
// body, outside the signature: the server delivers to each recipient only
// that recipient's envelope.
//
// Why the envelopes may sit outside the signature: an envelope only
// carries k. ReasonC is signed, and it commits to exactly one k (final
// review I-1): a reader checks the commitment, in constant time, before
// GCM runs, and GCM then authenticates the ciphertext under k and the AAD.
// A swapped, forged or replayed envelope yields some other k' (or
// nothing), the commitment does not match k', and the recipient sees
// "reason unreadable". So a tampered envelope can deny the reader the
// reason (which the server, that carries the envelopes, can always do by
// dropping them), but it can never make a different reason accepted as
// the signed one. The commitment also holds against the signer: AES-GCM
// alone is not key-committing, so without it a signer could build one
// ciphertext that opens to two different reasons under two keys and seal
// one key to some recipients and the other to the rest.

// ErrReasonUnreadable: no envelope for this reader, or the reason does not
// open (a missing, swapped or forged envelope).
var ErrReasonUnreadable = errors.New("items: reason unreadable")

const (
	reasonAAD     = "coffer team reason\x00"
	reasonKeyInfo = "coffer team reason key\x00"
	reasonCommitL = "coffer team reason commit\x00"

	// commitSize is the size of ReasonC's key commitment (HMAC-SHA-256).
	commitSize = sha256.Size
	// maxReasonC is the largest ReasonC: the reason plus the commitment,
	// nonce and tag (60 bytes).
	maxReasonC = commitSize + nonceSize + maxReason + tagSize

	// EnvelopeBoxSize is the exact size of one envelope's sealed k.
	EnvelopeBoxSize = keyBoxSize
	// MaxEnvelopes caps the envelopes of one request or approval: every
	// admin of a scope (MaxShares) plus the grantee.
	MaxEnvelopes = MaxShares + 1
	// MaxEnvelopesSize is the largest encoded envelope list
	// (EncodeEnvelopes): its count and MaxEnvelopes entries.
	MaxEnvelopesSize = 4 + MaxEnvelopes*(32+4+EnvelopeBoxSize)
)

// Envelope is k sealed to one recipient, keyed by the recipient's key id.
type Envelope struct {
	To  [32]byte
	Box []byte
}

// ReasonContext binds a ReasonC to its domain (DomainRequest or
// DomainApproval), team, request or grant id, signer (the requester or
// the approver), item and, for an approval, grantee and version (zero for
// a request); it is the GCM AAD, the commitment's input and part of each
// envelope's SealTo info. A ReasonC moved to another request or approval
// does not open.
func ReasonContext(domain string, teamID, id [16]byte, signer [32]byte, item [16]byte, grantee [32]byte, v uint64) []byte {
	var e wire.Enc
	e.Fixed([]byte(reasonAAD))
	e.String(domain)
	e.Fixed(teamID[:])
	e.Fixed(id[:])
	e.Fixed(signer[:])
	e.Fixed(item[:])
	e.Fixed(grantee[:])
	e.U64(v)
	return e.Out()
}

// reasonCommit is ReasonC's commitment to k under rctx.
func reasonCommit(k, rctx []byte) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte(reasonCommitL))
	m.Write(rctx)
	return m.Sum(nil)
}

func envelopeInfo(rctx []byte, to [32]byte) string {
	return string(label(reasonKeyInfo, rctx, to[:]))
}

// SealReason encrypts reason under a fresh k and seals k to each of to
// (deduplicated by key id). An empty reason gives no ciphertext and no
// envelopes. The reason must be valid text (validText); k is wiped.
func SealReason(reason string, rctx []byte, to []identity.Public) ([]byte, []Envelope, error) {
	if reason == "" {
		return nil, nil, nil
	}
	if !validText(reason, maxReason, false) {
		return nil, nil, fmt.Errorf("%w: reason", ErrMalformed)
	}
	k := make([]byte, keySize)
	defer secmem.Wipe(k)
	if _, err := rand.Read(k); err != nil {
		return nil, nil, err
	}
	ct, err := seal(k, []byte(reason), rctx)
	if err != nil {
		return nil, nil, err
	}
	c := append(reasonCommit(k, rctx), ct...)
	var envs []Envelope
	seen := map[[32]byte]bool{}
	for _, p := range to {
		if !p.Valid() {
			return nil, nil, fmt.Errorf("%w: reason recipient", ErrMalformed)
		}
		id := wire.KeyID(p.Sign)
		if seen[id] {
			continue
		}
		seen[id] = true
		box, err := identity.SealTo(p.Enc, envelopeInfo(rctx, id), k)
		if err != nil {
			return nil, nil, err
		}
		envs = append(envs, Envelope{To: id, Box: box})
	}
	if len(envs) > MaxEnvelopes {
		return nil, nil, fmt.Errorf("%w: %d reason recipients, at most %d", ErrTooLarge, len(envs), MaxEnvelopes)
	}
	slices.SortFunc(envs, func(a, b Envelope) int { return bytes.Compare(a.To[:], b.To[:]) })
	return c, envs, nil
}

// OpenReason opens ReasonC c as the reader me, whose unseal decrypts a
// SealTo output (identity.Open or the client's key holder). An empty c is
// an empty reason. Anything else that does not give valid text is
// ErrReasonUnreadable.
func OpenReason(unseal func(info string, sealed []byte) ([]byte, error), me [32]byte, rctx, c []byte, envs []Envelope) (string, error) {
	if len(c) == 0 {
		return "", nil
	}
	for _, e := range envs {
		if e.To != me {
			continue
		}
		k, err := unseal(envelopeInfo(rctx, me), e.Box)
		if err != nil {
			return "", ErrReasonUnreadable
		}
		defer secmem.Wipe(k)
		if len(k) != keySize || !validReasonC(c) {
			return "", ErrReasonUnreadable
		}
		// The commitment first, in constant time: a ciphertext that
		// would open under this k but was committed to another is
		// refused before GCM runs.
		if !hmac.Equal(c[:commitSize], reasonCommit(k, rctx)) {
			return "", ErrReasonUnreadable
		}
		p, err := open(k, c[commitSize:], rctx)
		if err != nil {
			return "", ErrReasonUnreadable
		}
		s := string(p)
		secmem.Wipe(p)
		if !validText(s, maxReason, false) {
			return "", ErrReasonUnreadable
		}
		return s, nil
	}
	return "", ErrReasonUnreadable
}

// validReasonC: empty, or a commitment and a GCM output of a non-empty
// reason of at most maxReason bytes.
func validReasonC(c []byte) bool {
	return len(c) == 0 || len(c) > commitSize+nonceSize+tagSize && len(c) <= maxReasonC
}

// EncodeEnvelopes appends the envelope list: U32 count, then each
// recipient key id and its box.
func EncodeEnvelopes(e *wire.Enc, envs []Envelope) {
	e.U32(uint32(len(envs)))
	for _, v := range envs {
		e.Fixed(v.To[:])
		e.Bytes(v.Box)
	}
}

// DecodeEnvelopes reads an envelope list written by EncodeEnvelopes: at
// most max (≤ MaxEnvelopes) entries, each box of exactly EnvelopeBoxSize,
// recipient ids unique. Errors are recorded in d.
func DecodeEnvelopes(d *wire.Dec, max int) []Envelope {
	n := d.U32()
	if n > uint32(min(max, MaxEnvelopes)) {
		d.Fail(fmt.Errorf("%w: %d reason envelopes, at most %d", ErrMalformed, n, min(max, MaxEnvelopes)))
		return nil
	}
	var out []Envelope
	seen := map[[32]byte]bool{}
	for i := uint32(0); i < n && d.Err() == nil; i++ {
		var v Envelope
		copy(v.To[:], d.Fixed(32))
		v.Box = d.Bytes(EnvelopeBoxSize)
		if d.Err() != nil {
			return nil
		}
		if len(v.Box) != EnvelopeBoxSize || seen[v.To] {
			d.Fail(fmt.Errorf("%w: reason envelope size or duplicate recipient", ErrMalformed))
			return nil
		}
		seen[v.To] = true
		out = append(out, v)
	}
	return out
}

// EnvelopeFor returns only the envelope addressed to id (none if absent).
func EnvelopeFor(envs []Envelope, id [32]byte) []Envelope {
	for _, e := range envs {
		if e.To == id {
			return []Envelope{e}
		}
	}
	return nil
}

// ReasonRecipients is everyone a reason about scope is sealed to: the
// admins who may approve in scope (its scope admins and the team admins,
// on st), plus extra (the grantee of an approval), sorted by key id.
func ReasonRecipients(st *teamlog.State, scope string, extra ...identity.Public) []identity.Public {
	var out []identity.Public
	if st != nil {
		for id, m := range st.Members {
			if isScopeAdmin(st, scope, id) {
				out = append(out, m.Public)
			}
		}
	}
	out = append(out, extra...)
	slices.SortFunc(out, func(a, b identity.Public) int {
		x, y := wire.KeyID(a.Sign), wire.KeyID(b.Sign)
		return bytes.Compare(x[:], y[:])
	})
	return out
}

// SealRequestReason seals reason for req (whose RequestID and ItemID are
// set) by requester in team teamID to the admins who may approve in scope
// on st, and sets req's Requester and ReasonC. NewRequest refuses to sign
// it as anyone else.
func SealRequestReason(st *teamlog.State, teamID [16]byte, scope string, requester [32]byte, req *Request, reason string) ([]Envelope, error) {
	r := *req
	r.Requester = requester
	c, envs, err := SealReason(reason, r.ReasonContext(teamID), ReasonRecipients(st, scope))
	if err != nil {
		return nil, err
	}
	req.Requester, req.ReasonC = requester, c
	return envs, nil
}

// SealApprovalReason seals reason for app (whose RequestID is set) of
// ver, by approver for grantee, to the grantee and the admins of ver's
// scope on st. It sets app's ReasonC and the fields its context binds
// (TeamID, ItemID, V, Tier, Scope, Grantee, Approver, and GrantID =
// GrantIDFor(team, app.RequestID, item, grantee, V)), as Approve does: the
// reason opens only in the approval Approve signs from app for the same
// approver and grantee.
func SealApprovalReason(st *teamlog.State, ver Version, approver [32]byte, grantee identity.Public, app *Approval, reason string) ([]Envelope, error) {
	a := *app
	a.TeamID, a.ItemID, a.V, a.Tier, a.Scope = ver.TeamID, ver.ItemID, ver.V, ver.Tier, ver.Scope
	a.Grantee, a.Approver = wire.KeyID(grantee.Sign), approver
	a.GrantID = GrantIDFor(ver.TeamID, a.RequestID, ver.ItemID, a.Grantee, ver.V)
	c, envs, err := SealReason(reason, a.ReasonContext(), ReasonRecipients(st, ver.Scope, grantee))
	if err != nil {
		return nil, err
	}
	a.ReasonC = c
	*app = a
	return envs, nil
}
