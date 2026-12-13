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
	"crypto/ed25519"
	"crypto/sha256"
	"errors"

	"coffer/internal/crypto/xwing"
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
	maxPublic    = 2*4 + ed25519.PublicKeySize + xwing.PublicKeySize
)

var (
	ErrRule          = errors.New("teamlog: rule violated")
	ErrNeedsKeyCheck = errors.New("teamlog: change needs security-key verification (not supported in this version)")
	ErrHead          = errors.New("teamlog: tree head not accepted")
	ErrKind          = errors.New("teamlog: unknown entry kind")
)

// entryHashLabel prefixes EntryHash.
const entryHashLabel = "coffer-team-entry"

// EntryHash is SHA-256("coffer-team-entry" ‖ kind ‖ body). The next entry's
// Header.Prev must equal it. It does NOT cover the signature list: the Merkle
// leaf of an entry must be merkle.LeafHash(Entry.Marshal()), over the full
// encoding including signatures. Apply only accepts a canonical signature
// list (see Entry), so that leaf is unique per (body, signer set).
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
// key id, and every signature is exactly 64 bytes. So one (body, signer set)
// has exactly one encoding. Prev (EntryHash) excludes the signatures; the
// Merkle leaf is computed over the full Marshal().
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
		return Entry{}, ErrKind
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

func decPublic(d *wire.Dec) identity.Public {
	b := d.Bytes(maxPublic)
	if b == nil {
		return identity.Public{}
	}
	p, err := identity.UnmarshalPublic(b)
	if err != nil {
		d.Fixed(-1) // poison the decoder
		return identity.Public{}
	}
	return p
}

func encKeys(e *wire.Enc, ks []ed25519.PublicKey) {
	e.U16(uint16(len(ks)))
	for _, k := range ks {
		e.Fixed(k)
	}
}

func decKeys(d *wire.Dec, max int) []ed25519.PublicKey {
	n := int(d.U16())
	if n > max {
		d.Fixed(-1)
		return nil
	}
	var out []ed25519.PublicKey
	for i := 0; i < n; i++ {
		k := d.Fixed(ed25519.PublicKeySize)
		if k == nil {
			return nil
		}
		out = append(out, ed25519.PublicKey(k))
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
	n := int(d.U16())
	if n > maxNodes {
		d.Fixed(-1)
		return nil
	}
	var out []Node
	for i := 0; i < n; i++ {
		var nd Node
		nd.Key = ed25519.PublicKey(d.Fixed(ed25519.PublicKeySize))
		nd.Role = d.U8()
		nd.Addr = d.String(maxAddr)
		out = append(out, nd)
	}
	return out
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
	var e wire.Enc
	g.Header.enc(&e)
	e.String(g.Name)
	for _, f := range g.Founders {
		encPublic(&e, f.Public)
		e.String(f.Name)
	}
	encNodes(&e, g.Nodes)
	encKeys(&e, g.Witnesses)
	e.U8(g.Quorum)
	e.U16(g.KnockPort)
	e.U64(uint64(g.Created))
	return e.Out()
}

func (g *Genesis) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x Genesis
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
	if err := d.Done(); err != nil {
		return err
	}
	*g = x
	return nil
}

// MemberAdd adds a member to one scope.
type MemberAdd struct {
	Header
	Member identity.Public
	Name   string
	Scope  string
}

func (m MemberAdd) Marshal() []byte {
	var e wire.Enc
	m.Header.enc(&e)
	encPublic(&e, m.Member)
	e.String(m.Name)
	e.String(m.Scope)
	return e.Out()
}

func (m *MemberAdd) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x MemberAdd
	x.Header.dec(d)
	x.Member = decPublic(d)
	x.Name = d.String(maxName)
	x.Scope = d.String(maxScope)
	if err := d.Done(); err != nil {
		return err
	}
	*m = x
	return nil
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
	var e wire.Enc
	m.Header.enc(&e)
	e.Fixed(m.Key[:])
	e.String(m.Scope)
	return e.Out()
}

func (m *MemberRemove) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x MemberRemove
	x.Header.dec(d)
	copy(x.Key[:], d.Fixed(32))
	x.Scope = d.String(maxScope)
	if err := d.Done(); err != nil {
		return err
	}
	*m = x
	return nil
}

// ScopeAdminChange is the body shared by ScopeAdminAdd and ScopeAdminRemove.
type ScopeAdminChange struct {
	Header
	Scope string
	Key   [32]byte
}

func (s ScopeAdminChange) Marshal() []byte {
	var e wire.Enc
	s.Header.enc(&e)
	e.String(s.Scope)
	e.Fixed(s.Key[:])
	return e.Out()
}

func (s *ScopeAdminChange) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x ScopeAdminChange
	x.Header.dec(d)
	x.Scope = d.String(maxScope)
	copy(x.Key[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return err
	}
	*s = x
	return nil
}

type ScopeAdminAdd struct{ ScopeAdminChange }
type ScopeAdminRemove struct{ ScopeAdminChange }

// TeamAdminChange is the body shared by TeamAdminAdd and TeamAdminRemove.
type TeamAdminChange struct {
	Header
	Key [32]byte
}

func (s TeamAdminChange) Marshal() []byte {
	var e wire.Enc
	s.Header.enc(&e)
	e.Fixed(s.Key[:])
	return e.Out()
}

func (s *TeamAdminChange) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x TeamAdminChange
	x.Header.dec(d)
	copy(x.Key[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return err
	}
	*s = x
	return nil
}

type TeamAdminAdd struct{ TeamAdminChange }
type TeamAdminRemove struct{ TeamAdminChange }

// ScopeChange is the body shared by ScopeCreate and ScopeDelete.
type ScopeChange struct {
	Header
	Scope string
}

func (s ScopeChange) Marshal() []byte {
	var e wire.Enc
	s.Header.enc(&e)
	e.String(s.Scope)
	return e.Out()
}

func (s *ScopeChange) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x ScopeChange
	x.Header.dec(d)
	x.Scope = d.String(maxScope)
	if err := d.Done(); err != nil {
		return err
	}
	*s = x
	return nil
}

type ScopeCreate struct{ ScopeChange }
type ScopeDelete struct{ ScopeChange }

// NodeSet replaces the node set.
type NodeSet struct {
	Header
	Nodes []Node
}

func (n NodeSet) Marshal() []byte {
	var e wire.Enc
	n.Header.enc(&e)
	encNodes(&e, n.Nodes)
	return e.Out()
}

func (n *NodeSet) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x NodeSet
	x.Header.dec(d)
	x.Nodes = decNodes(d)
	if err := d.Done(); err != nil {
		return err
	}
	*n = x
	return nil
}

// WitnessSet replaces the witness set and quorum.
type WitnessSet struct {
	Header
	Witnesses []ed25519.PublicKey
	Quorum    uint8
}

func (w WitnessSet) Marshal() []byte {
	var e wire.Enc
	w.Header.enc(&e)
	encKeys(&e, w.Witnesses)
	e.U8(w.Quorum)
	return e.Out()
}

func (w *WitnessSet) Unmarshal(b []byte) error {
	d := wire.NewDec(b, maxBody)
	var x WitnessSet
	x.Header.dec(d)
	x.Witnesses = decKeys(d, maxWitnesses)
	x.Quorum = d.U8()
	if err := d.Done(); err != nil {
		return err
	}
	*w = x
	return nil
}

// HeadDomain is the signature domain of tree heads (server and witnesses).
const HeadDomain = "teamlog/head"

// TreeHead is a signed statement of the log's size and Merkle root.
type TreeHead struct {
	TeamID [16]byte
	Size   uint64
	Root   [32]byte
	Time   int64
}

func (h TreeHead) Marshal() []byte {
	var e wire.Enc
	e.Fixed(h.TeamID[:])
	e.U64(h.Size)
	e.Fixed(h.Root[:])
	e.U64(uint64(h.Time))
	return e.Out()
}

func UnmarshalTreeHead(b []byte) (TreeHead, error) {
	d := wire.NewDec(b, 16+8+32+8)
	var h TreeHead
	copy(h.TeamID[:], d.Fixed(16))
	h.Size = d.U64()
	copy(h.Root[:], d.Fixed(32))
	h.Time = int64(d.U64())
	if err := d.Done(); err != nil {
		return TreeHead{}, err
	}
	return h, nil
}

// CoSigned is a tree head with the log server's and witnesses' signatures.
type CoSigned struct {
	Head      TreeHead
	Server    wire.Signed
	Witnesses []wire.Signed
}
