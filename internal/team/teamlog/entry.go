// Package teamlog is the team log: signed governance entries, the rules of
// spec §9.1 that every client checks on replay, and co-signed tree heads.
//
// Every entry is hostile input. Apply refuses any entry whose signatures do
// not satisfy its rule against the admin set in force just before it, and
// every body carries a header binding it to its team and its exact position
// in the log (Seq and the hash of the previous entry), so a server cannot
// re-append an old signed entry or move one between teams.
package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"

	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// Kind is the type of a log entry.
type Kind uint8

const (
	KindGenesis Kind = 1 + iota
	KindMemberAdd
	KindMemberRemove
	KindScopeAdminAdd
	KindScopeAdminRemove
	KindTeamAdminAdd
	KindTeamAdminRemove
	KindScopeCreate
	KindScopeDelete
	KindNodeSet
	KindWitnessSet
	KindPolicySet
	KindGroupCreate
	KindGroupDelete
	KindGroupMembers
	// KindEmergencyStop and KindEmergencyResume are reserved for the
	// emergency stop and its undoing (§11.3), which need two team admins'
	// security keys: Apply refuses both with ErrNeedsKeyCheck until
	// security keys exist (plan 4, P6-1).
	KindEmergencyStop
	KindEmergencyResume
)

var kindNames = map[Kind]string{
	KindGenesis:          "genesis",
	KindMemberAdd:        "member-add",
	KindMemberRemove:     "member-remove",
	KindScopeAdminAdd:    "scope-admin-add",
	KindScopeAdminRemove: "scope-admin-remove",
	KindTeamAdminAdd:     "team-admin-add",
	KindTeamAdminRemove:  "team-admin-remove",
	KindScopeCreate:      "scope-create",
	KindScopeDelete:      "scope-delete",
	KindNodeSet:          "node-set",
	KindWitnessSet:       "witness-set",
	KindPolicySet:        "policy-set",
	KindGroupCreate:      "group-create",
	KindGroupDelete:      "group-delete",
	KindGroupMembers:     "group-members",
	KindEmergencyStop:    "emergency-stop",
	KindEmergencyResume:  "emergency-resume",
}

// Known reports whether k is a kind this version understands.
func (k Kind) Known() bool { _, ok := kindNames[k]; return ok }

func (k Kind) String() string {
	if n, ok := kindNames[k]; ok {
		return n
	}
	return "unknown"
}

// Domain is the signature domain for entries of kind k: "teamlog/" + name.
// Unknown kinds get a domain no valid entry uses.
func (k Kind) Domain() string { return "teamlog/" + k.String() }

// Node roles in the node set (§10.6).
const (
	RoleFront uint8 = 1
	RoleShard uint8 = 2
	RoleLog   uint8 = 3
)

// Encoding caps. Every length is checked before allocation.
const (
	MaxEntry     = 1 << 20
	MaxSigs      = 16
	maxBody      = 256 << 10
	maxName      = 256
	maxScope     = 128
	maxAddr      = 256
	maxNodes     = 256
	maxWitnesses = 32

	// MaxGroupBatch caps the keys of one GroupMembers entry, adds and
	// removals together (P3-3): 32 KiB of key ids, so the entry with
	// MaxSigs signatures fits a pending entry (64 KiB).
	MaxGroupBatch = 1024
)

var (
	ErrRule          = errors.New("teamlog: rule violated")
	ErrNeedsKeyCheck = errors.New("teamlog: change needs security-key verification (not supported in this version)")
	ErrHead          = errors.New("teamlog: tree head not accepted")
	ErrKind          = errors.New("teamlog: unknown entry kind")
	// ErrHeadTime marks a head refused for its time alone (too old, or
	// in the future): often this computer's clock (N8). It wraps ErrHead.
	ErrHeadTime = fmt.Errorf("%w: head time", ErrHead)
	// ErrNotImplemented marks a valid request this version does not
	// support (a policy for the top tier). It is not an ErrRule.
	ErrNotImplemented = errors.New("teamlog: not implemented in this version")
)

// entryHashLabel prefixes EntryHash.
const entryHashLabel = "coffer-team-entry"

// EntryHash is SHA-256("coffer-team-entry" ‖ kind ‖ body). The next entry's
// Header.Prev must equal it, and it is the identity of a governance action.
// It does NOT cover the signature list: the Merkle leaf of an entry is
// merkle.LeafHash(Entry.Marshal()), over the full encoding including
// signatures, and the same body can be logged with different signature lists
// (another eligible signer subset, or a signer signing twice with a
// different nonce). The leaf is therefore unique only per signature list,
// which the server chooses. Inclusion checks must compute the leaf from the
// entry bytes the server returned, after checking that their EntryHash is
// the expected one, never from a local re-encoding.
func EntryHash(k Kind, body []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(entryHashLabel))
	h.Write([]byte{byte(k)})
	h.Write(body)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Entry is a body plus admin signatures over it, each under k.Domain().
//
// Apply accepts only a canonical signature list: every signer is eligible for
// the entry's rule and verifies, signers are distinct and strictly sorted by
// key id, and every signature is exactly 64 bytes. So one signature list has
// exactly one encoding; which list is logged is the server's choice (see
// EntryHash). Prev (EntryHash) excludes the signatures; the Merkle leaf is
// computed over the full Marshal().
type Entry struct {
	Kind Kind
	Body []byte
	Sigs []wire.Signed
}

// Marshal is U8 kind ‖ Bytes(body) ‖ U16 n ‖ n × (U8 alg ‖ signer[32] ‖
// sig[64]). A signature's Domain and Body are not sent: on decode they are
// the entry's kind domain and body, and Apply checks them for entries built
// in memory.
func (e Entry) Marshal() []byte {
	var enc wire.Enc
	enc.U8(uint8(e.Kind))
	enc.Bytes(e.Body)
	enc.U16(uint16(len(e.Sigs)))
	for _, s := range e.Sigs {
		enc.U8(s.Alg)
		enc.Fixed(s.Signer[:])
		enc.Fixed(s.Sig) // exactly 64 bytes in any entry Apply accepts
	}
	return enc.Out()
}

// UnmarshalEntry strictly decodes an entry. It checks the kind and the
// encoding, not the signatures or the body.
func UnmarshalEntry(b []byte) (Entry, error) {
	d := wire.NewDec(b, MaxEntry)
	var e Entry
	e.Kind = Kind(d.U8())
	e.Body = d.Bytes(maxBody)
	n := d.U16()
	if n > MaxSigs {
		return Entry{}, wire.ErrTooLong
	}
	dom := e.Kind.Domain()
	for i := 0; i < int(n); i++ {
		var s wire.Signed
		s.Alg = d.U8()
		copy(s.Signer[:], d.Fixed(32))
		s.Sig = d.Fixed(ed25519.SignatureSize)
		s.Domain = dom
		s.Body = e.Body
		e.Sigs = append(e.Sigs, s)
	}
	if err := d.Done(); err != nil {
		return Entry{}, err
	}
	if !e.Kind.Known() {
		return Entry{}, unknownKind(e.Kind)
	}
	return e, nil
}

// Header starts every body. Seq is the number of entries before this one;
// Prev is EntryHash of the previous entry (zero for genesis); Proposer is the
// key id of the admin who proposed it, who must also sign it.
type Header struct {
	TeamID   [16]byte
	Seq      uint64
	Prev     [32]byte
	Proposer [32]byte
}

func (h Header) enc(e *wire.Enc) {
	e.Fixed(h.TeamID[:])
	e.U64(h.Seq)
	e.Fixed(h.Prev[:])
	e.Fixed(h.Proposer[:])
}

// BodyHeader decodes the Header at the start of an entry body of any kind,
// without decoding or checking the rest (Apply does that).
func BodyHeader(body []byte) (Header, error) {
	const n = 16 + 8 + 32 + 32
	if len(body) < n {
		return Header{}, wire.ErrTruncated
	}
	var h Header
	h.dec(wire.NewDec(body[:n], n))
	return h, nil
}

// hdr gives every body type (they all embed Header) a way to reach it.
func (h Header) hdr() Header { return h }

func (h *Header) dec(d *wire.Dec) {
	copy(h.TeamID[:], d.Fixed(16))
	h.Seq = d.U64()
	copy(h.Prev[:], d.Fixed(32))
	copy(h.Proposer[:], d.Fixed(32))
}

// Node is one entry of the node set.
type Node struct {
	Key  ed25519.PublicKey
	Role uint8
	Addr string
}

// Founder is a founding team admin.
type Founder struct {
	Public identity.Public
	Name   string
}

func encPublic(e *wire.Enc, p identity.Public) { e.Bytes(p.Marshal()) }

// decPublic decodes and checks a Public (identity.UnmarshalPublic); a bad
// one fails the decoder.
func decPublic(d *wire.Dec) identity.Public {
	p, err := identity.UnmarshalPublic(d.Bytes(identity.PublicSize))
	if err != nil {
		d.Fail(err)
	}
	return p
}

func encKeys(e *wire.Enc, ks []ed25519.PublicKey) {
	e.U16(uint16(len(ks)))
	for _, k := range ks {
		e.Fixed(k)
	}
}

// decCount reads a U16 count; a count over max fails the decoder.
func decCount(d *wire.Dec, max int) int {
	n := int(d.U16())
	if n > max {
		d.Fail(wire.ErrTooLong)
		return 0
	}
	return n
}

func decKeys(d *wire.Dec, max int) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for range decCount(d, max) {
		out = append(out, ed25519.PublicKey(d.Fixed(ed25519.PublicKeySize)))
	}
	return out
}

func encNodes(e *wire.Enc, ns []Node) {
	e.U16(uint16(len(ns)))
	for _, n := range ns {
		e.Fixed(n.Key)
		e.U8(n.Role)
		e.String(n.Addr)
	}
}

func decNodes(d *wire.Dec) []Node {
	var out []Node
	for range decCount(d, maxNodes) {
		var nd Node
		nd.Key = ed25519.PublicKey(d.Fixed(ed25519.PublicKeySize))
		nd.Role = d.U8()
		nd.Addr = d.String(maxAddr)
		out = append(out, nd)
	}
	return out
}

// encode is the canonical body encoding: the header, then fields.
func encode(h Header, fields func(*wire.Enc)) []byte {
	var e wire.Enc
	h.enc(&e)
	fields(&e)
	return e.Out()
}

// decode decodes body b into a fresh T with fields (which reads the header
// first) and stores it in *dst only on success, so a failed Unmarshal leaves
// *dst unchanged.
func decode[T any](dst *T, b []byte, fields func(*T, *wire.Dec)) error {
	var x T
	d := wire.NewDec(b, maxBody)
	fields(&x, d)
	if err := d.Done(); err != nil {
		return err
	}
	*dst = x
	return nil
}

// Genesis creates the team.
type Genesis struct {
	Header
	Name      string
	Founders  [2]Founder
	Nodes     []Node
	Witnesses []ed25519.PublicKey
	Quorum    uint8
	KnockPort uint16
	Created   int64
}

func (g Genesis) Marshal() []byte {
	return encode(g.Header, func(e *wire.Enc) {
		e.String(g.Name)
		for _, f := range g.Founders {
			encPublic(e, f.Public)
			e.String(f.Name)
		}
		encNodes(e, g.Nodes)
		encKeys(e, g.Witnesses)
		e.U8(g.Quorum)
		e.U16(g.KnockPort)
		e.U64(uint64(g.Created))
	})
}

func (g *Genesis) Unmarshal(b []byte) error {
	return decode(g, b, func(x *Genesis, d *wire.Dec) {
		x.Header.dec(d)
		x.Name = d.String(maxName)
		for i := range x.Founders {
			x.Founders[i].Public = decPublic(d)
			x.Founders[i].Name = d.String(maxName)
		}
		x.Nodes = decNodes(d)
		x.Witnesses = decKeys(d, maxWitnesses)
		x.Quorum = d.U8()
		x.KnockPort = d.U16()
		x.Created = int64(d.U64())
	})
}

// MemberAdd adds a member to one scope.
type MemberAdd struct {
	Header
	Member identity.Public
	Name   string
	Scope  string
}

func (m MemberAdd) Marshal() []byte {
	return encode(m.Header, func(e *wire.Enc) {
		encPublic(e, m.Member)
		e.String(m.Name)
		e.String(m.Scope)
	})
}

func (m *MemberAdd) Unmarshal(b []byte) error {
	return decode(m, b, func(x *MemberAdd, d *wire.Dec) {
		x.Header.dec(d)
		x.Member = decPublic(d)
		x.Name = d.String(maxName)
		x.Scope = d.String(maxScope)
	})
}

// MemberRemove removes a member from one scope. An empty Scope (a zero-length
// string; no scope can have that name) instead removes a member who is in no
// scope from the team (R15); that needs 2 team admins.
type MemberRemove struct {
	Header
	Key   [32]byte
	Scope string
}

func (m MemberRemove) Marshal() []byte {
	return encode(m.Header, func(e *wire.Enc) {
		e.Fixed(m.Key[:])
		e.String(m.Scope)
	})
}

func (m *MemberRemove) Unmarshal(b []byte) error {
	return decode(m, b, func(x *MemberRemove, d *wire.Dec) {
		x.Header.dec(d)
		copy(x.Key[:], d.Fixed(32))
		x.Scope = d.String(maxScope)
	})
}

// ScopeAdminChange is the body of KindScopeAdminAdd and KindScopeAdminRemove.
type ScopeAdminChange struct {
	Header
	Scope string
	Key   [32]byte
}

func (s ScopeAdminChange) Marshal() []byte {
	return encode(s.Header, func(e *wire.Enc) {
		e.String(s.Scope)
		e.Fixed(s.Key[:])
	})
}

func (s *ScopeAdminChange) Unmarshal(b []byte) error {
	return decode(s, b, func(x *ScopeAdminChange, d *wire.Dec) {
		x.Header.dec(d)
		x.Scope = d.String(maxScope)
		copy(x.Key[:], d.Fixed(32))
	})
}

// TeamAdminChange is the body of KindTeamAdminAdd and KindTeamAdminRemove.
type TeamAdminChange struct {
	Header
	Key [32]byte
}

func (s TeamAdminChange) Marshal() []byte {
	return encode(s.Header, func(e *wire.Enc) { e.Fixed(s.Key[:]) })
}

func (s *TeamAdminChange) Unmarshal(b []byte) error {
	return decode(s, b, func(x *TeamAdminChange, d *wire.Dec) {
		x.Header.dec(d)
		copy(x.Key[:], d.Fixed(32))
	})
}

// ScopeChange is the body of KindScopeCreate and KindScopeDelete.
type ScopeChange struct {
	Header
	Scope string
}

func (s ScopeChange) Marshal() []byte {
	return encode(s.Header, func(e *wire.Enc) { e.String(s.Scope) })
}

func (s *ScopeChange) Unmarshal(b []byte) error {
	return decode(s, b, func(x *ScopeChange, d *wire.Dec) {
		x.Header.dec(d)
		x.Scope = d.String(maxScope)
	})
}

// NodeSet replaces the node set.
type NodeSet struct {
	Header
	Nodes []Node
}

func (n NodeSet) Marshal() []byte {
	return encode(n.Header, func(e *wire.Enc) { encNodes(e, n.Nodes) })
}

func (n *NodeSet) Unmarshal(b []byte) error {
	return decode(n, b, func(x *NodeSet, d *wire.Dec) {
		x.Header.dec(d)
		x.Nodes = decNodes(d)
	})
}

// WitnessSet replaces the witness set and quorum.
type WitnessSet struct {
	Header
	Witnesses []ed25519.PublicKey
	Quorum    uint8
}

func (w WitnessSet) Marshal() []byte {
	return encode(w.Header, func(e *wire.Enc) {
		encKeys(e, w.Witnesses)
		e.U8(w.Quorum)
	})
}

func (w *WitnessSet) Unmarshal(b []byte) error {
	return decode(w, b, func(x *WitnessSet, d *wire.Dec) {
		x.Header.dec(d)
		x.Witnesses = decKeys(d, maxWitnesses)
		x.Quorum = d.U8()
	})
}

// Tiers, equal to the items.Tier values.
const (
	TierStandard  uint8 = 1
	TierSensitive uint8 = 2
	TierTop       uint8 = 3
)

// Policy ceiling bounds, in seconds (§6.5, P2-18).
const (
	MinCeiling          = 60
	SensitiveMaxCeiling = 7 * 24 * 3600
)

// PolicySet sets the approval policy of one (scope, tier) (§6.5, P2-4).
// Ceiling is in seconds; 0 means until revoked (standard only).
type PolicySet struct {
	Header
	Scope          string
	Tier           uint8
	K              uint8
	Ceiling        uint64
	ReasonRequired bool
}

func (p PolicySet) Marshal() []byte {
	return encode(p.Header, func(e *wire.Enc) {
		e.String(p.Scope)
		e.U8(p.Tier)
		e.U8(p.K)
		e.U64(p.Ceiling)
		var r uint8
		if p.ReasonRequired {
			r = 1
		}
		e.U8(r)
	})
}

// errBool is the decode error for a flag byte other than 0 or 1.
var errBool = errors.New("teamlog: flag byte is not 0 or 1")

func (p *PolicySet) Unmarshal(b []byte) error {
	return decode(p, b, func(x *PolicySet, d *wire.Dec) {
		x.Header.dec(d)
		x.Scope = d.String(maxScope)
		x.Tier = d.U8()
		x.K = d.U8()
		x.Ceiling = d.U64()
		switch d.U8() {
		case 0:
		case 1:
			x.ReasonRequired = true
		default:
			d.Fail(errBool)
		}
	})
}

// GroupCreate creates a group in one scope (P3-3). GroupID is 16 random
// bytes chosen by the proposer; it is never reused, even after a delete.
type GroupCreate struct {
	Header
	GroupID [16]byte
	Scope   string
	Name    string
}

func (g GroupCreate) Marshal() []byte {
	return encode(g.Header, func(e *wire.Enc) {
		e.Fixed(g.GroupID[:])
		e.String(g.Scope)
		e.String(g.Name)
	})
}

func (g *GroupCreate) Unmarshal(b []byte) error {
	return decode(g, b, func(x *GroupCreate, d *wire.Dec) {
		x.Header.dec(d)
		copy(x.GroupID[:], d.Fixed(16))
		x.Scope = d.String(maxScope)
		x.Name = d.String(maxName)
	})
}

// GroupDelete deletes a group, leaving a tombstone (P3-3, P3-11).
type GroupDelete struct {
	Header
	GroupID [16]byte
}

func (g GroupDelete) Marshal() []byte {
	return encode(g.Header, func(e *wire.Enc) { e.Fixed(g.GroupID[:]) })
}

func (g *GroupDelete) Unmarshal(b []byte) error {
	return decode(g, b, func(x *GroupDelete, d *wire.Dec) {
		x.Header.dec(d)
		copy(x.GroupID[:], d.Fixed(16))
	})
}

// EmergencyStop is the body of KindEmergencyStop and KindEmergencyResume:
// its header only. Apply refuses both kinds before reading it (P6-1).
type EmergencyStop struct {
	Header
}

func (s EmergencyStop) Marshal() []byte {
	return encode(s.Header, func(*wire.Enc) {})
}

func (s *EmergencyStop) Unmarshal(b []byte) error {
	return decode(s, b, func(x *EmergencyStop, d *wire.Dec) { x.Header.dec(d) })
}

// GroupMembers adds and removes members of a group (P3-3). Each list is
// strictly ascending by key id, and the two hold at most MaxGroupBatch keys
// in all; the decoder refuses anything else. That they are disjoint and not
// both empty is a rule (Apply).
type GroupMembers struct {
	Header
	GroupID     [16]byte
	Add, Remove [][32]byte
}

// encIDs writes a key list; GroupMembers.Marshal has checked its length.
func encIDs(e *wire.Enc, ids [][32]byte) {
	e.U16(uint16(len(ids)))
	for _, id := range ids {
		e.Fixed(id[:])
	}
}

// errOrder is the decode error for a key list that is not strictly
// ascending.
var errOrder = errors.New("teamlog: key list not strictly ascending")

// decIDs reads at most max key ids, which must be strictly ascending.
func decIDs(d *wire.Dec, max int) [][32]byte {
	n := decCount(d, max)
	var out [][32]byte
	for i := 0; i < n && d.Err() == nil; i++ {
		var id [32]byte
		copy(id[:], d.Fixed(32))
		if i > 0 && bytes.Compare(out[i-1][:], id[:]) >= 0 {
			d.Fail(errOrder)
			break
		}
		out = append(out, id)
	}
	return out
}

// Marshal panics on more than MaxGroupBatch keys in all: a caller bug (a
// U16 count would otherwise wrap), as wire.Enc.Bytes panics on an
// over-long string.
func (g GroupMembers) Marshal() []byte {
	if len(g.Add)+len(g.Remove) > MaxGroupBatch {
		panic("teamlog: more than MaxGroupBatch key ids")
	}
	return encode(g.Header, func(e *wire.Enc) {
		e.Fixed(g.GroupID[:])
		encIDs(e, g.Add)
		encIDs(e, g.Remove)
	})
}

func (g *GroupMembers) Unmarshal(b []byte) error {
	return decode(g, b, func(x *GroupMembers, d *wire.Dec) {
		x.Header.dec(d)
		copy(x.GroupID[:], d.Fixed(16))
		x.Add = decIDs(d, MaxGroupBatch)
		x.Remove = decIDs(d, MaxGroupBatch-len(x.Add))
	})
}
