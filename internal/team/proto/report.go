package proto

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"coffer/internal/team/items"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Bad-wrap reports (P6-15). The server cannot open a wrap or a re-wrap,
// so it cannot check one at upload: the member who opens it does. A
// member whose own wrap of a group key does not open to the key
// (BadWrap), or whose key job finds a grant's re-wrapped shares do not
// match the version's commitment (BadRewrap), signs a BadReport and sends
// it (TypeReportBad). The server records it and alerts the scope's
// admins, naming the reporter and the signers of the bytes, and blames
// no one: a report may itself be false. It changes no access.

// errBadReport is every BadReport decoding or verification failure.
var errBadReport = errors.New("proto: malformed bad report")

// DomainBadReport is the signature domain of a BadReport.
const DomainBadReport = "team/bad-report"

// What a BadReport is about.
const (
	BadWrap   uint8 = 1 // the reporter's wrap of a group key does not open to the key
	BadRewrap uint8 = 2 // a grant's re-wrapped shares do not match the version's commitment
)

const (
	// MaxBodyBadReport caps a signed BadReport (TypeReportBad's Blob).
	MaxBodyBadReport = 4 << 10
	// MaxBadSigners caps a BadReport's signers: every approver of a grant
	// (at most items.MaxShares) and one more (a wrap's signer and the
	// key's generator; or the re-wrappers, each also counted once).
	MaxBadSigners = items.MaxShares + 1
	// MaxBadNote caps a BadReport's note, in bytes.
	MaxBadNote = 256
)

// BadReport is a member's report of bytes that did not open for it.
// TeamID is the team; What is BadWrap or BadRewrap; Group the group (of
// the key, or of the grant); Rekey the re-key count of the key the bytes
// were for (BadWrap: the wrap's key; BadRewrap: the re-wraps' key); Grant
// the grant whose re-wraps are bad (BadRewrap only, zero for BadWrap);
// Signers whose bytes went in (distinct, non-zero, 1 to MaxBadSigners);
// Note a short line of the reporter's own (empty or valid text).
type BadReport struct {
	TeamID  [16]byte
	What    uint8
	Group   [16]byte
	Rekey   uint32
	Grant   [16]byte
	Signers [][32]byte
	Note    string
}

// Marshal is team[16] ‖ U8 what ‖ group[16] ‖ U32 rekey ‖ grant[16] ‖ U8
// count ‖ signers[32]… ‖ Bytes(note).
func (r BadReport) Marshal() []byte {
	var e wire.Enc
	e.Fixed(r.TeamID[:])
	e.U8(r.What)
	e.Fixed(r.Group[:])
	e.U32(r.Rekey)
	e.Fixed(r.Grant[:])
	e.U8(uint8(len(r.Signers)))
	for _, s := range r.Signers {
		e.Fixed(s[:])
	}
	e.String(r.Note)
	return e.Out()
}

// UnmarshalBadReport strictly decodes a BadReport: a known What, a
// non-zero group, a grant set for BadRewrap only, 1 to MaxBadSigners
// distinct non-zero signers, a note of at most MaxBadNote bytes that is
// empty or valid text (teamlog.ValidText), and no trailing bytes.
func UnmarshalBadReport(b []byte) (BadReport, error) {
	d := wire.NewDec(b, MaxBodyBadReport)
	var r BadReport
	copy(r.TeamID[:], d.Fixed(16))
	r.What = d.U8()
	copy(r.Group[:], d.Fixed(16))
	r.Rekey = d.U32()
	copy(r.Grant[:], d.Fixed(16))
	n := int(d.U8())
	if d.Err() == nil && (n == 0 || n > MaxBadSigners) {
		d.Fail(fmt.Errorf("%d signers", n))
	}
	seen := make(map[[32]byte]bool, n)
	for range n {
		if d.Err() != nil {
			break
		}
		var s [32]byte
		copy(s[:], d.Fixed(32))
		if s == ([32]byte{}) || seen[s] {
			d.Fail(errors.New("a zero or repeated signer"))
		}
		seen[s] = true
		r.Signers = append(r.Signers, s)
	}
	r.Note = d.String(MaxBadNote)
	if err := d.Done(); err != nil {
		return BadReport{}, fmt.Errorf("%w: %w", errBadReport, err)
	}
	switch {
	case r.What != BadWrap && r.What != BadRewrap:
		return BadReport{}, fmt.Errorf("%w: what %d", errBadReport, r.What)
	case r.Group == ([16]byte{}):
		return BadReport{}, fmt.Errorf("%w: no group", errBadReport)
	case (r.Grant == ([16]byte{})) != (r.What == BadWrap):
		return BadReport{}, fmt.Errorf("%w: a grant names a bad re-wrap only", errBadReport)
	case r.Note != "" && !teamlog.ValidText(r.Note):
		return BadReport{}, fmt.Errorf("%w: note", errBadReport)
	}
	return r, nil
}

// VerifyBadReport decodes and checks a signed BadReport of team teamID
// by the member whose signing key is pub: the domain, a strict body, the
// team, and the signature.
func VerifyBadReport(teamID [16]byte, s wire.Signed, pub ed25519.PublicKey) (BadReport, error) {
	if s.Domain != DomainBadReport {
		return BadReport{}, fmt.Errorf("%w: domain %q", errBadReport, s.Domain)
	}
	r, err := UnmarshalBadReport(s.Body)
	if err != nil {
		return BadReport{}, err
	}
	if r.TeamID != teamID {
		return BadReport{}, fmt.Errorf("%w: of another team", errBadReport)
	}
	if err := s.Verify(pub); err != nil {
		return BadReport{}, fmt.Errorf("%w: %w", errBadReport, err)
	}
	return r, nil
}
