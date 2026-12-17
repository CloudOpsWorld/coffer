// Package groupkey is a group's key (spec §10.6, plan 3 P3-1, P3-4): an
// X-Wing key pair made by a member of the group, its signed public record
// (Key), and the private seed sealed to each member's identity key (Wrap).
//
// Only a current member of the group generates, wraps or re-wraps a group
// key, so nobody outside the group ever holds its private half. Clients
// accept a key only against their verified team state, and a member checks
// its wrap by deriving the public key from the opened seed: signatures on
// wraps only attribute them. A group private key is never persisted; the
// seed is wiped after use, on every error path included (P3-12).
package groupkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Signature domains.
const (
	DomainKey  = "group/key"
	DomainWrap = "group/wrap"
)

// Key classes (P3-1). ClassTop is the plan-4 seam: a key wrapped to the
// members' top-tier keys. VerifyKey refuses it with ErrNotImplemented.
const (
	ClassMember uint8 = 1
	ClassTop    uint8 = 2
)

var (
	ErrMalformed      = errors.New("groupkey: malformed group key or wrap")
	ErrNotMember      = errors.New("groupkey: not a current member of a live group")
	ErrKeyMismatch    = errors.New("groupkey: the wrapped seed is not the group key's")
	ErrNotImplemented = errors.New("groupkey: key class not implemented")
	ErrStale          = errors.New("groupkey: re-key count above the team state's")
)

const (
	keyHashLabel = "coffer group key\x00"
	wrapLabel    = "coffer group wrap\x00"

	// sealedSize is identity.SealTo's output for a 32-byte seed.
	sealedSize = identity.SealOverhead + xwing.SeedSize

	keySize  = 16 + 16 + 4 + 1 + 4 + xwing.PublicKeySize + 32
	wrapSize = 16 + 16 + 4 + 32 + 32 + 32 + 4 + sealedSize

	// MaxSignedKey and MaxSignedWrap are the encoded sizes of a signed key
	// and a signed wrap (both bodies have a fixed size when valid).
	MaxSignedKey  = 1 + 32 + 4 + len(DomainKey) + 4 + keySize + 4 + ed25519.SignatureSize
	MaxSignedWrap = 1 + 32 + 4 + len(DomainWrap) + 4 + wrapSize + 4 + ed25519.SignatureSize
)

// wipe zeroes a secret. Every wipe in this package goes through it, so
// tests can record what was wiped (PF3-8).
var wipe = secmem.Wipe

// Key is a group's public key record, signed under DomainKey by its
// Generator, a member of the group at Rekey.
type Key struct {
	TeamID, GroupID [16]byte
	Rekey           uint32
	Class           uint8
	Public          []byte // X-Wing public key (1216 bytes)
	Generator       [32]byte
}

// Marshal is the canonical key body.
func (k Key) Marshal() []byte {
	var e wire.Enc
	e.Fixed(k.TeamID[:])
	e.Fixed(k.GroupID[:])
	e.U32(k.Rekey)
	e.U8(k.Class)
	e.Bytes(k.Public)
	e.Fixed(k.Generator[:])
	return e.Out()
}

// Hash is SHA-256("coffer group key\x00" ‖ body): what approvals and wraps
// name the key by.
func (k Key) Hash() [32]byte {
	h := sha256.New()
	h.Write([]byte(keyHashLabel))
	h.Write(k.Marshal())
	return [32]byte(h.Sum(nil))
}

// UnmarshalKey strictly decodes a key body: bounded, a public key of at
// most 1216 bytes, no trailing bytes. It does not check the class or the
// key itself (VerifyKey does).
func UnmarshalKey(b []byte) (Key, error) {
	d := wire.NewDec(b, keySize)
	var k Key
	copy(k.TeamID[:], d.Fixed(16))
	copy(k.GroupID[:], d.Fixed(16))
	k.Rekey = d.U32()
	k.Class = d.U8()
	k.Public = d.Bytes(xwing.PublicKeySize)
	copy(k.Generator[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return Key{}, fmt.Errorf("%w: key: %w", ErrMalformed, err)
	}
	return k, nil
}

// Wrap is a group key's seed sealed to one member, signed under DomainWrap
// by its Wrapper. Sealed is identity.SealTo(member's Enc, wrapInfo, seed).
type Wrap struct {
	TeamID, GroupID [16]byte
	Rekey           uint32
	KeyHash         [32]byte
	Member, Wrapper [32]byte
	Sealed          []byte
}

// Marshal is the canonical wrap body.
func (w Wrap) Marshal() []byte {
	var e wire.Enc
	e.Fixed(w.TeamID[:])
	e.Fixed(w.GroupID[:])
	e.U32(w.Rekey)
	e.Fixed(w.KeyHash[:])
	e.Fixed(w.Member[:])
	e.Fixed(w.Wrapper[:])
	e.Bytes(w.Sealed)
	return e.Out()
}

// UnmarshalWrap strictly decodes a wrap body: bounded, a sealed seed of
// exactly the size a 32-byte seal has, no trailing bytes.
func UnmarshalWrap(b []byte) (Wrap, error) {
	d := wire.NewDec(b, wrapSize)
	var w Wrap
	copy(w.TeamID[:], d.Fixed(16))
	copy(w.GroupID[:], d.Fixed(16))
	w.Rekey = d.U32()
	copy(w.KeyHash[:], d.Fixed(32))
	copy(w.Member[:], d.Fixed(32))
	copy(w.Wrapper[:], d.Fixed(32))
	w.Sealed = d.Bytes(sealedSize)
	if err := d.Done(); err != nil {
		return Wrap{}, fmt.Errorf("%w: wrap: %w", ErrMalformed, err)
	}
	if len(w.Sealed) != sealedSize {
		return Wrap{}, fmt.Errorf("%w: wrap: sealed seed of %d bytes", ErrMalformed, len(w.Sealed))
	}
	return w, nil
}

// wrapInfo is the seal info of k's wrap to member: "coffer group wrap\x00"
// ‖ team ‖ group ‖ U32(rekey) ‖ keyHash ‖ member, all fixed width, so it
// parses one way. It is built from the key, so a wrap opens only against
// the key it was made for.
func wrapInfo(k Key, member [32]byte) string {
	var e wire.Enc
	e.Fixed([]byte(wrapLabel))
	e.Fixed(k.TeamID[:])
	e.Fixed(k.GroupID[:])
	e.U32(k.Rekey)
	h := k.Hash()
	e.Fixed(h[:])
	e.Fixed(member[:])
	return string(e.Out())
}

// Private is an opened group key. Call Wipe when done; it is never
// persisted (P3-12).
type Private struct {
	seed []byte
	key  Key
}

// Key returns the public record of p (a copy); the zero Key for nil.
func (p *Private) Key() Key {
	if p == nil {
		return Key{}
	}
	k := p.key
	k.Public = bytes.Clone(k.Public)
	return k
}

// Open decrypts an identity.SealTo output addressed to the group key.
func (p *Private) Open(info string, sealed []byte) ([]byte, error) {
	if p == nil || len(p.seed) != xwing.SeedSize {
		return nil, identity.ErrOpen
	}
	return identity.OpenSeed(p.seed, info, sealed)
}

// Wipe zeroes the seed. It is safe on nil and idempotent; a wiped Private
// opens and wraps nothing.
func (p *Private) Wipe() {
	if p == nil || p.seed == nil {
		return
	}
	wipe(p.seed)
	p.seed = nil
}

// WipeWith is Wipe through w instead of this package's wipe: a caller that
// records its own wipes (client.wipeSeed, PF3-8) passes its hook. w must
// zero the slice it is given. It is safe on nil and idempotent.
func (p *Private) WipeWith(w func([]byte)) {
	if p == nil || p.seed == nil {
		return
	}
	w(p.seed)
	p.seed = nil
}

// memberKey returns the signing key of key id if it is a current member of
// the live group id.
func memberKey(st *teamlog.State, group [16]byte, id [32]byte, who string) (ed25519.PublicKey, error) {
	if !st.InGroup(group, id) {
		return nil, fmt.Errorf("%w: the %s %x is not in group %x", ErrNotMember, who, id, group)
	}
	m, ok := st.Members[id]
	if !ok {
		return nil, fmt.Errorf("%w: the %s %x is not in the team", ErrNotMember, who, id)
	}
	return m.Public.Sign, nil
}

// New generates a key for group at the state's Rekey, as me, a current
// member of the group, and signs its record. The seed is 32 bytes read from
// rnd.
func New(st *teamlog.State, group [16]byte, me *identity.Identity, rnd io.Reader) (wire.Signed, *Private, error) {
	if st == nil || me == nil || len(me.Sign) != ed25519.PrivateKeySize {
		return wire.Signed{}, nil, ErrMalformed
	}
	if me.TeamID != st.TeamID {
		return wire.Signed{}, nil, fmt.Errorf("%w: identity of another team", ErrMalformed)
	}
	g, ok := st.Group(group)
	if !ok {
		return wire.Signed{}, nil, fmt.Errorf("%w: no live group %x", ErrNotMember, group)
	}
	mine := wire.KeyID(me.Sign.Public().(ed25519.PublicKey))
	if _, err := memberKey(st, group, mine, "generator"); err != nil {
		return wire.Signed{}, nil, err
	}
	seed := make([]byte, xwing.SeedSize)
	if _, err := io.ReadFull(rnd, seed); err != nil {
		wipe(seed)
		return wire.Signed{}, nil, err
	}
	xk, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		wipe(seed)
		return wire.Signed{}, nil, err
	}
	k := Key{TeamID: st.TeamID, GroupID: group, Rekey: g.Rekey, Class: ClassMember, Public: xk.Public(), Generator: mine}
	return wire.Sign(me.Sign, DomainKey, k.Marshal()), &Private{seed: seed, key: k}, nil
}

// NewWrap seals p's seed to member, signed by me. It checks no state:
// VerifyWrap does. The caller must take member from the verified state's
// Members (st.Members), never from its own input or a server's claim.
func NewWrap(p *Private, me *identity.Identity, member identity.Public) (wire.Signed, error) {
	if p == nil || len(p.seed) != xwing.SeedSize {
		return wire.Signed{}, fmt.Errorf("%w: no key to wrap", ErrMalformed)
	}
	return SealWrap(p.key, p.seed, me, member)
}

// SealWrap seals seed to member as a wrap of k, signed by me: NewWrap's
// step, and its only production caller. Sealing needs no secret beyond
// member's public key, and the result is signed with the caller's own
// identity, so exporting it gives no one a power they lack. It checks
// nothing about seed: a seed that is not k's shows only when member
// opens the wrap (OpenWrap: ErrKeyMismatch, P6-15). Tests use it to play
// a member that wraps a wrong seed.
func SealWrap(k Key, seed []byte, me *identity.Identity, member identity.Public) (wire.Signed, error) {
	if len(seed) != xwing.SeedSize || me == nil || len(me.Sign) != ed25519.PrivateKeySize || !member.Valid() {
		return wire.Signed{}, ErrMalformed
	}
	mid := wire.KeyID(member.Sign)
	sealed, err := identity.SealTo(member.Enc, wrapInfo(k, mid), seed)
	if err != nil {
		return wire.Signed{}, err
	}
	w := Wrap{
		TeamID: k.TeamID, GroupID: k.GroupID, Rekey: k.Rekey, KeyHash: k.Hash(),
		Member: mid, Wrapper: wire.KeyID(me.Sign.Public().(ed25519.PublicKey)), Sealed: sealed,
	}
	return wire.Sign(me.Sign, DomainWrap, w.Marshal()), nil
}

// VerifyKey checks a signed key record against st: the domain and a strict
// body; st's team; a live group; the signer is the Generator and a current
// member of the group; Rekey at most the group's (ErrStale above it);
// ClassMember (ClassTop: ErrNotImplemented); a 1216-byte public key that
// accepts an encapsulation.
//
// A key of an older Rekey passes (P3-4): callers demand the current one for
// new approvals and jobs, and accept an older one only to open grants made
// or re-wrapped at it.
func VerifyKey(st *teamlog.State, s wire.Signed) (Key, error) {
	if st == nil {
		return Key{}, fmt.Errorf("%w: no team state", ErrMalformed)
	}
	if s.Domain != DomainKey {
		return Key{}, fmt.Errorf("%w: key domain %q", ErrMalformed, s.Domain)
	}
	k, err := UnmarshalKey(s.Body)
	if err != nil {
		return Key{}, err
	}
	if k.TeamID != st.TeamID {
		return Key{}, fmt.Errorf("%w: key of another team", ErrMalformed)
	}
	g, ok := st.Group(k.GroupID)
	if !ok {
		return Key{}, fmt.Errorf("%w: no live group %x", ErrNotMember, k.GroupID)
	}
	if s.Signer != k.Generator {
		return Key{}, fmt.Errorf("%w: key signed by someone other than its generator", ErrMalformed)
	}
	pub, err := memberKey(st, k.GroupID, k.Generator, "generator")
	if err != nil {
		return Key{}, err
	}
	if err := s.Verify(pub); err != nil {
		return Key{}, fmt.Errorf("%w: key: %w", ErrMalformed, err)
	}
	if k.Rekey > g.Rekey {
		return Key{}, fmt.Errorf("%w: key at rekey %d, group at %d", ErrStale, k.Rekey, g.Rekey)
	}
	if err := checkPublic(k); err != nil {
		return Key{}, err
	}
	return k, nil
}

// checkPublic checks a key's class (ClassMember; ClassTop:
// ErrNotImplemented) and its public key (1216 bytes, accepts an
// encapsulation).
func checkPublic(k Key) error {
	switch k.Class {
	case ClassMember:
	case ClassTop:
		return fmt.Errorf("%w: class %d (top)", ErrNotImplemented, k.Class)
	default:
		return fmt.Errorf("%w: key class %d", ErrMalformed, k.Class)
	}
	if len(k.Public) != xwing.PublicKeySize {
		return fmt.Errorf("%w: public key of %d bytes", ErrMalformed, len(k.Public))
	}
	ss, _, err := xwing.Encapsulate(k.Public)
	wipe(ss)
	if err != nil {
		return fmt.Errorf("%w: public key refuses encapsulation", ErrMalformed)
	}
	return nil
}

// ErrNotPinned: an older key whose hash is not the one the caller pinned.
var ErrNotPinned = errors.New("groupkey: the key is not the one the grant names")

// VerifyPinnedKey checks a signed key of a re-key count BELOW the group's
// current one against st when its generator need not be a current member
// (T8-1): the caller pins its hash (want) from approvals it validated on
// st (approvers outside the group named that key). It checks the domain,
// a strict body, the team, a live group, Rekey < the group's Rekey, the
// signer is the Generator, Hash() == want (ErrNotPinned), the class and
// the public key (as VerifyKey). The signature is checked when the
// generator is still a member of the team (its key known on st);
// otherwise the pinned hash binds the body. A key at the current re-key
// count must come from VerifyKey: a generator leaving bumps the count.
func VerifyPinnedKey(st *teamlog.State, s wire.Signed, want [32]byte) (Key, error) {
	if st == nil {
		return Key{}, fmt.Errorf("%w: no team state", ErrMalformed)
	}
	if s.Domain != DomainKey {
		return Key{}, fmt.Errorf("%w: key domain %q", ErrMalformed, s.Domain)
	}
	k, err := UnmarshalKey(s.Body)
	if err != nil {
		return Key{}, err
	}
	if k.TeamID != st.TeamID {
		return Key{}, fmt.Errorf("%w: key of another team", ErrMalformed)
	}
	g, ok := st.Group(k.GroupID)
	if !ok {
		return Key{}, fmt.Errorf("%w: no live group %x", ErrNotMember, k.GroupID)
	}
	if k.Rekey >= g.Rekey {
		return Key{}, fmt.Errorf("%w: a pinned key must be older than the group's (key at rekey %d, group at %d)", ErrNotPinned, k.Rekey, g.Rekey)
	}
	if s.Signer != k.Generator {
		return Key{}, fmt.Errorf("%w: key signed by someone other than its generator", ErrMalformed)
	}
	if h := k.Hash(); subtle.ConstantTimeCompare(h[:], want[:]) != 1 {
		return Key{}, ErrNotPinned
	}
	if m, ok := st.Members[k.Generator]; ok {
		if err := s.Verify(m.Public.Sign); err != nil {
			return Key{}, fmt.Errorf("%w: key: %w", ErrMalformed, err)
		}
	}
	if err := checkPublic(k); err != nil {
		return Key{}, err
	}
	return k, nil
}

// VerifyPinnedWrap checks me's signed wrap of k, a key from
// VerifyPinnedKey, when its wrapper need not be a current member (T8-1):
// the domain, a strict body naming k, Member is me, the signer is the
// Wrapper (its signature checked when its key is known on st). Nothing
// here vouches for the seed: OpenWrap accepts it only if it derives k's
// public key, which a forged wrap cannot.
func VerifyPinnedWrap(st *teamlog.State, k Key, s wire.Signed, me [32]byte) (Wrap, error) {
	if st == nil {
		return Wrap{}, fmt.Errorf("%w: no team state", ErrMalformed)
	}
	if s.Domain != DomainWrap {
		return Wrap{}, fmt.Errorf("%w: wrap domain %q", ErrMalformed, s.Domain)
	}
	w, err := UnmarshalWrap(s.Body)
	if err != nil {
		return Wrap{}, err
	}
	if err := sameKey(k, w); err != nil {
		return Wrap{}, err
	}
	if w.Member != me {
		return Wrap{}, fmt.Errorf("%w: the wrap is for another member", ErrNotMember)
	}
	// Its own bound: only a key older than the group's current one may
	// stand on a pin (the current key's wraps need VerifyWrap).
	if k.TeamID != st.TeamID {
		return Wrap{}, fmt.Errorf("%w: wrap of another team", ErrMalformed)
	}
	g, ok := st.Group(k.GroupID)
	if !ok {
		return Wrap{}, fmt.Errorf("%w: no live group %x", ErrNotMember, k.GroupID)
	}
	if k.Rekey >= g.Rekey {
		return Wrap{}, fmt.Errorf("%w: a pinned wrap must be of a key older than the group's (key at rekey %d, group at %d)",
			ErrNotPinned, k.Rekey, g.Rekey)
	}
	if s.Signer != w.Wrapper {
		return Wrap{}, fmt.Errorf("%w: wrap signed by someone other than its wrapper", ErrMalformed)
	}
	if m, ok := st.Members[w.Wrapper]; ok {
		if err := s.Verify(m.Public.Sign); err != nil {
			return Wrap{}, fmt.Errorf("%w: wrap: %w", ErrMalformed, err)
		}
	}
	return w, nil
}

// VerifyWrap checks a signed wrap of k against st: the domain and a strict
// body; the team, group, rekey and key hash are k's; k's Rekey is at most
// the group's; the signer is the Wrapper and a current member of the
// group; the Member is a current member. It does not open the wrap.
func VerifyWrap(st *teamlog.State, k Key, s wire.Signed) (Wrap, error) {
	if st == nil {
		return Wrap{}, fmt.Errorf("%w: no team state", ErrMalformed)
	}
	if s.Domain != DomainWrap {
		return Wrap{}, fmt.Errorf("%w: wrap domain %q", ErrMalformed, s.Domain)
	}
	w, err := UnmarshalWrap(s.Body)
	if err != nil {
		return Wrap{}, err
	}
	if err := sameKey(k, w); err != nil {
		return Wrap{}, err
	}
	if k.TeamID != st.TeamID {
		return Wrap{}, fmt.Errorf("%w: wrap of another team", ErrMalformed)
	}
	g, ok := st.Group(k.GroupID)
	if !ok {
		return Wrap{}, fmt.Errorf("%w: no live group %x", ErrNotMember, k.GroupID)
	}
	if k.Rekey > g.Rekey {
		return Wrap{}, fmt.Errorf("%w: key at rekey %d, group at %d", ErrStale, k.Rekey, g.Rekey)
	}
	if s.Signer != w.Wrapper {
		return Wrap{}, fmt.Errorf("%w: wrap signed by someone other than its wrapper", ErrMalformed)
	}
	pub, err := memberKey(st, k.GroupID, w.Wrapper, "wrapper")
	if err != nil {
		return Wrap{}, err
	}
	if err := s.Verify(pub); err != nil {
		return Wrap{}, fmt.Errorf("%w: wrap: %w", ErrMalformed, err)
	}
	if _, err := memberKey(st, k.GroupID, w.Member, "member"); err != nil {
		return Wrap{}, err
	}
	return w, nil
}

// sameKey reports whether w names k: team, group, rekey and key hash.
func sameKey(k Key, w Wrap) error {
	h := k.Hash()
	if w.TeamID != k.TeamID || w.GroupID != k.GroupID || w.Rekey != k.Rekey ||
		subtle.ConstantTimeCompare(w.KeyHash[:], h[:]) != 1 {
		return fmt.Errorf("%w: the wrap names another key", ErrMalformed)
	}
	return nil
}

// OpenWrap opens me's wrap w of k: w.Member must be me. It derives the
// public key from the opened seed and compares it with k.Public
// (ErrKeyMismatch), wiping the seed on every error.
//
// Contract: k must come from VerifyKey and w from VerifyWrap, both against
// the caller's verified state (or VerifyPinnedKey and VerifyPinnedWrap for
// an older key a validated grant pins). OpenWrap checks no state: beyond the member
// and that w names k, it checks only that the opened seed matches
// k.Public.
func OpenWrap(k Key, w Wrap, me *identity.Identity) (*Private, error) {
	if me == nil || len(me.Sign) != ed25519.PrivateKeySize {
		return nil, ErrMalformed
	}
	if w.Member != wire.KeyID(me.Sign.Public().(ed25519.PublicKey)) {
		return nil, fmt.Errorf("%w: the wrap is for another member", ErrNotMember)
	}
	if err := sameKey(k, w); err != nil {
		return nil, err
	}
	seed, err := identity.OpenSeed(me.EncSeed, wrapInfo(k, w.Member), w.Sealed)
	if err != nil {
		return nil, err
	}
	if len(seed) != xwing.SeedSize {
		wipe(seed)
		return nil, fmt.Errorf("%w: wrapped seed of %d bytes", ErrMalformed, len(seed))
	}
	xk, err := xwing.NewKeyFromSeed(seed)
	if err != nil {
		wipe(seed)
		return nil, err
	}
	if subtle.ConstantTimeCompare(xk.Public(), k.Public) != 1 {
		wipe(seed)
		return nil, ErrKeyMismatch
	}
	kc := k
	kc.Public = bytes.Clone(k.Public)
	return &Private{seed: seed, key: kc}, nil
}
