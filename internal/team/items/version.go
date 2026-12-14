// Package items is team items: versions with their keys (spec §6.3), and
// the requests and approvals that make a grant (spec §6.4), with k = 1.
//
// Version v of an item has three keys:
//
//   - D_v, 32 random bytes: the content is AES-256-GCM under D_v;
//   - a_v, 32 random bytes: with k = 1 every admin of the scope holds a_v
//     itself, sealed to its identity key (identity.SealTo);
//   - W_v = AES-256-GCM(HKDF-SHA-256(a_v, info = "coffer team wrap" ‖
//     team-id ‖ item-id ‖ U64(v)), D_v), which only the server stores.
//
// Opening needs a_v and W_v of the same version. The signed version body
// carries SHA-256(W_v), never W_v itself, so a client that holds the signed
// version (every admin does, for its share) does not hold W_v.
//
// Eligibility (who may author, approve or be granted) is checked against
// the teamlog.State passed in, that is the state at the time of checking,
// not the state when an object was signed.
package items

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Tier is an item's tier (spec §6.2).
type Tier uint8

const (
	TierStandard  Tier = 1
	TierSensitive Tier = 2
	TierTop       Tier = 3 // reserved; refused with ErrNotImplemented
)

// Signature domains.
const (
	DomainVersion  = "item/version"
	DomainApproval = "item/approval"
	DomainRequest  = "item/request"
)

var (
	ErrNotImplemented = errors.New("items: top tier is not implemented")
	ErrTier           = errors.New("items: unknown tier")
	ErrOpen           = errors.New("items: cannot open")
	ErrBadVersion     = errors.New("items: bad version")
	ErrMalformed      = errors.New("items: malformed encoding")
	ErrNotAdmin       = errors.New("items: not an admin of the scope")
)

const (
	keySize   = 32
	nonceSize = 12
	tagSize   = 16

	// wSize is the size of W_v: nonce ‖ GCM(D_v).
	wSize = nonceSize + keySize + tagSize
	// shareSize is the size of an identity.SealTo of a 32-byte secret.
	shareSize = xwing.CiphertextSize + nonceSize + keySize + tagSize

	// MaxContent caps a version's plaintext.
	MaxContent = 1 << 20
	maxCipher  = nonceSize + MaxContent + tagSize
	maxShares  = 1024
	maxScope   = 256
	maxReason  = 1024
	maxBody    = 2*16 + 4 + maxScope + 8 + 1 + 4 + maxCipher + 32 + 4 + maxShares*(32+4+shareSize) + 32

	// KDF and AAD labels. Each is followed by fixed-width fields or a
	// length-prefixed scope, so every concatenation parses one way.
	wrapInfo   = "coffer team wrap"
	wrapAAD    = "coffer team wrap aad\x00"
	contentAAD = "coffer team content\x00"
	shareInfo  = "coffer team item share\x00"
	grantInfo  = "coffer team grant share\x00"
)

// Version is one version of a team item. W is the server part; it is not
// in the signed body, which carries WSum = SHA-256(W) instead. Shares maps
// an admin's key id to SealTo(admin, a_v).
type Version struct {
	TeamID     [16]byte
	ItemID     [16]byte
	Scope      string
	V          uint64
	Tier       Tier
	Ciphertext []byte
	W          []byte
	WSum       [32]byte
	Shares     map[[32]byte][]byte
	Author     [32]byte
}

// checkTier refuses TierTop (ErrNotImplemented) and unknown tiers.
func checkTier(t Tier) error {
	switch t {
	case TierStandard, TierSensitive:
		return nil
	case TierTop:
		return ErrNotImplemented
	}
	return fmt.Errorf("%w %d", ErrTier, t)
}

// validText: valid UTF-8, no leading or trailing white space, and no
// control, format, line or paragraph separator characters (as teamlog's
// names), so what an admin is shown is what was signed. Empty is allowed
// only when empty is.
func validText(s string, max int, empty bool) bool {
	if s == "" {
		return empty
	}
	if len(s) > max || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

// context is team ‖ item ‖ U64(v) ‖ U8(tier) ‖ U32(len scope) ‖ scope.
func context(teamID, itemID [16]byte, scope string, v uint64, tier Tier) []byte {
	var e wire.Enc
	e.Fixed(teamID[:])
	e.Fixed(itemID[:])
	e.U64(v)
	e.U8(uint8(tier))
	e.String(scope)
	return e.Out()
}

func (ver *Version) context() []byte {
	return context(ver.TeamID, ver.ItemID, ver.Scope, ver.V, ver.Tier)
}

func label(l string, parts ...[]byte) []byte {
	return slices.Concat(append([][]byte{[]byte(l)}, parts...)...)
}

// wrapKey is HKDF-SHA-256(a, info = "coffer team wrap" ‖ team ‖ item ‖
// U64(v)), exactly as spec §6.3. The caller wipes it.
func wrapKey(a []byte, teamID, itemID [16]byte, v uint64) ([]byte, error) {
	var e wire.Enc
	e.Fixed([]byte(wrapInfo))
	e.Fixed(teamID[:])
	e.Fixed(itemID[:])
	e.U64(v)
	return hkdf.Key(sha256.New, a, nil, string(e.Out()), keySize)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// seal is nonce ‖ AES-256-GCM(key, plain, aad).
func seal(key, plain, aad []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, nonceSize, nonceSize+len(plain)+tagSize)
	if _, err := rand.Read(out); err != nil {
		return nil, err
	}
	return g.Seal(out, out, plain, aad), nil
}

func open(key, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < nonceSize+tagSize {
		return nil, ErrOpen
	}
	g, err := gcm(key)
	if err != nil {
		return nil, ErrOpen
	}
	p, err := g.Open(nil, sealed[:nonceSize], sealed[nonceSize:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return p, nil
}

func randKey() ([]byte, error) {
	k := make([]byte, keySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// NewVersion encrypts content as version v of an item. It generates fresh
// D and a, seals a to every admin in admins, computes W, and wipes D and a
// before returning. admins must be the admins of the scope (its scope
// admins plus the team admins); VerifyVersion refuses a share to anyone
// else. author is recorded as the author; sign the result with Sign.
func NewVersion(teamID, itemID [16]byte, scope string, v uint64, tier Tier, content []byte, admins []identity.Public, author *identity.Identity) (Version, error) {
	if err := checkTier(tier); err != nil {
		return Version{}, err
	}
	if !validText(scope, maxScope, false) || v == 0 || len(content) > MaxContent {
		return Version{}, fmt.Errorf("%w: bad scope, version number or content size", ErrBadVersion)
	}
	if author == nil || !author.Public().Valid() {
		return Version{}, fmt.Errorf("%w: bad author", ErrBadVersion)
	}
	if len(admins) == 0 || len(admins) > maxShares {
		return Version{}, fmt.Errorf("%w: needs 1 to %d admins", ErrBadVersion, maxShares)
	}
	ver := Version{
		TeamID: teamID, ItemID: itemID, Scope: scope, V: v, Tier: tier,
		Shares: make(map[[32]byte][]byte, len(admins)),
		Author: wire.KeyID(author.Public().Sign),
	}
	for _, p := range admins {
		if !p.Valid() {
			return Version{}, fmt.Errorf("%w: bad admin key", ErrBadVersion)
		}
		if _, dup := ver.Shares[wire.KeyID(p.Sign)]; dup {
			return Version{}, fmt.Errorf("%w: duplicate admin", ErrBadVersion)
		}
		ver.Shares[wire.KeyID(p.Sign)] = nil
	}

	d, err := randKey()
	if err != nil {
		return Version{}, err
	}
	defer secmem.Wipe(d)
	a, err := randKey()
	if err != nil {
		return Version{}, err
	}
	defer secmem.Wipe(a)

	ctx := ver.context()
	if ver.Ciphertext, err = seal(d, content, label(contentAAD, ctx)); err != nil {
		return Version{}, err
	}
	wk, err := wrapKey(a, teamID, itemID, v)
	if err != nil {
		return Version{}, err
	}
	defer secmem.Wipe(wk)
	if ver.W, err = seal(wk, d, label(wrapAAD, ctx)); err != nil {
		return Version{}, err
	}
	ver.WSum = sha256.Sum256(ver.W)
	for _, p := range admins {
		k := wire.KeyID(p.Sign)
		if ver.Shares[k], err = identity.SealTo(p.Enc, string(label(shareInfo, ctx, k[:])), a); err != nil {
			return Version{}, err
		}
	}
	return ver, nil
}

// OpenVersion decrypts ver's content with a (a_v, from ShareOf or
// GranteeShare) and w (W_v, from the server). It uses only the w given,
// never ver.W. Every failure is ErrOpen (or ErrNotImplemented / ErrTier).
// D is wiped before return; the caller owns and wipes the content.
func OpenVersion(ver Version, a []byte, w []byte) (content []byte, err error) {
	if err := checkTier(ver.Tier); err != nil {
		return nil, err
	}
	if len(a) != keySize || len(w) != wSize {
		return nil, ErrOpen
	}
	if ver.WSum != ([32]byte{}) {
		if s := sha256.Sum256(w); subtle.ConstantTimeCompare(s[:], ver.WSum[:]) != 1 {
			return nil, ErrOpen
		}
	}
	wk, err := wrapKey(a, ver.TeamID, ver.ItemID, ver.V)
	if err != nil {
		return nil, ErrOpen
	}
	defer secmem.Wipe(wk)
	ctx := ver.context()
	d, err := open(wk, w, label(wrapAAD, ctx))
	if err != nil {
		return nil, ErrOpen
	}
	defer secmem.Wipe(d)
	if len(d) != keySize {
		return nil, ErrOpen
	}
	return open(d, ver.Ciphertext, label(contentAAD, ctx))
}

// CheckW reports whether w is the W committed to by ver (SHA-256). The
// server uses it before storing W.
func CheckW(ver Version, w []byte) error {
	s := sha256.Sum256(w)
	if len(w) != wSize || subtle.ConstantTimeCompare(s[:], ver.WSum[:]) != 1 {
		return fmt.Errorf("%w: W does not match the version", ErrBadVersion)
	}
	return nil
}

// ShareOf opens the caller's own sealed share of a_v. The caller wipes it.
func ShareOf(ver Version, id *identity.Identity) (a []byte, err error) {
	if err := checkTier(ver.Tier); err != nil {
		return nil, err
	}
	if id == nil {
		return nil, ErrOpen
	}
	p := id.Public()
	if !p.Valid() {
		return nil, ErrOpen
	}
	k := wire.KeyID(p.Sign)
	sealed, ok := ver.Shares[k]
	if !ok {
		return nil, ErrOpen
	}
	a, err = id.Open(string(label(shareInfo, ver.context(), k[:])), sealed)
	if err != nil {
		return nil, ErrOpen
	}
	if len(a) != keySize {
		secmem.Wipe(a)
		return nil, ErrOpen
	}
	return a, nil
}

// Marshal is the canonical body that the author signs: TeamID ‖ ItemID ‖
// String(Scope) ‖ U64(V) ‖ U8(Tier) ‖ Bytes(Ciphertext) ‖ WSum ‖
// U32(count) ‖ count × (key id ‖ Bytes(share)), key ids strictly ascending
// ‖ Author. W itself is not in it.
func (ver Version) Marshal() []byte {
	var e wire.Enc
	e.Fixed(ver.TeamID[:])
	e.Fixed(ver.ItemID[:])
	e.String(ver.Scope)
	e.U64(ver.V)
	e.U8(uint8(ver.Tier))
	e.Bytes(ver.Ciphertext)
	e.Fixed(ver.WSum[:])
	keys := make([][32]byte, 0, len(ver.Shares))
	for k := range ver.Shares {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y [32]byte) int { return bytes.Compare(x[:], y[:]) })
	e.U32(uint32(len(keys)))
	for _, k := range keys {
		e.Fixed(k[:])
		e.Bytes(ver.Shares[k])
	}
	e.Fixed(ver.Author[:])
	return e.Out()
}

// UnmarshalVersion strictly decodes a version body: bounded, canonical
// (share key ids strictly ascending, exact share size), no trailing bytes.
// It does not check signatures or eligibility; see VerifyVersion.
func UnmarshalVersion(b []byte) (Version, error) {
	d := wire.NewDec(b, maxBody)
	var ver Version
	copy(ver.TeamID[:], d.Fixed(16))
	copy(ver.ItemID[:], d.Fixed(16))
	ver.Scope = d.String(maxScope)
	ver.V = d.U64()
	ver.Tier = Tier(d.U8())
	ver.Ciphertext = d.Bytes(maxCipher)
	copy(ver.WSum[:], d.Fixed(32))
	n := d.U32()
	if n > maxShares {
		d.Fail(ErrMalformed)
	}
	ver.Shares = make(map[[32]byte][]byte)
	var prev []byte
	for i := uint32(0); i < n; i++ {
		k := d.Fixed(32)
		s := d.Bytes(shareSize)
		if k == nil { // the decoder has failed
			break
		}
		if len(s) != shareSize || (prev != nil && bytes.Compare(prev, k) >= 0) {
			d.Fail(ErrMalformed)
			break
		}
		prev = k
		ver.Shares[[32]byte(k)] = s
	}
	copy(ver.Author[:], d.Fixed(32))
	if err := d.Done(); err != nil {
		return Version{}, fmt.Errorf("%w: version: %w", ErrMalformed, err)
	}
	if !validText(ver.Scope, maxScope, false) || len(ver.Ciphertext) < nonceSize+tagSize {
		return Version{}, fmt.Errorf("%w: version fields", ErrMalformed)
	}
	return ver, nil
}

// Sign signs ver's body under DomainVersion. author must be ver.Author.
func (ver Version) Sign(author *identity.Identity) (wire.Signed, error) {
	if author == nil {
		return wire.Signed{}, fmt.Errorf("%w: no author", ErrBadVersion)
	}
	p := author.Public()
	if !p.Valid() || wire.KeyID(p.Sign) != ver.Author {
		return wire.Signed{}, fmt.Errorf("%w: signer is not the author", ErrBadVersion)
	}
	return wire.Sign(author.Sign, DomainVersion, ver.Marshal()), nil
}

// isScopeAdmin: a scope admin of scope or a team admin ("the admins of a
// scope", spec §6.1), who is also a member of the directory.
func isScopeAdmin(st *teamlog.State, scope string, id [32]byte) bool {
	if _, ok := st.Members[id]; !ok {
		return false
	}
	if st.TeamAdmins[id] {
		return true
	}
	as, ok := st.Scopes[scope]
	return ok && as[id]
}

// inScope: a member of scope, or an admin of it.
func inScope(st *teamlog.State, scope string, id [32]byte) bool {
	m, ok := st.Members[id]
	if !ok {
		return false
	}
	return slices.Contains(m.Scopes, scope) || isScopeAdmin(st, scope, id)
}

// VerifyVersion checks a signed version against st, the team state at the
// time of checking, and returns it (with W nil: fetch W from the server and
// check it with CheckW). It checks: the domain; the body; the team id; the
// tier; that the scope exists; that the signer is the author, a member, and
// signed it; that every share is addressed to an admin of the scope; and
// that the author may write it:
//
//   - an admin of the scope (spec §9.1: create an item, raise its tier), or
//   - the grantee of edit, a use+edit approval for version V-1 of the same
//     item, who is in the scope. The caller must already have validated
//     edit with ValidGrant against version V-1 (spec §6.4); VerifyVersion
//     checks only that it names this author, item, version and rights.
//
// Errors wrap ErrBadVersion, ErrMalformed, ErrNotAdmin, ErrTier or
// ErrNotImplemented.
func VerifyVersion(st *teamlog.State, s wire.Signed, edit *Approval) (Version, error) {
	if st == nil {
		return Version{}, fmt.Errorf("%w: no state", ErrBadVersion)
	}
	if s.Domain != DomainVersion {
		return Version{}, fmt.Errorf("%w: domain %q", ErrBadVersion, s.Domain)
	}
	ver, err := UnmarshalVersion(s.Body)
	if err != nil {
		return Version{}, err
	}
	if err := checkTier(ver.Tier); err != nil {
		return Version{}, err
	}
	if ver.TeamID != st.TeamID || ver.V == 0 {
		return Version{}, fmt.Errorf("%w: other team or version 0", ErrBadVersion)
	}
	if _, ok := st.Scopes[ver.Scope]; !ok {
		return Version{}, fmt.Errorf("%w: no scope %q", ErrBadVersion, ver.Scope)
	}
	if s.Signer != ver.Author {
		return Version{}, fmt.Errorf("%w: signer is not the author", ErrBadVersion)
	}
	m, ok := st.Members[ver.Author]
	if !ok {
		return Version{}, fmt.Errorf("%w: author is not a member", ErrNotAdmin)
	}
	if err := s.Verify(m.Public.Sign); err != nil {
		return Version{}, fmt.Errorf("%w: %w", ErrBadVersion, err)
	}
	if !isScopeAdmin(st, ver.Scope, ver.Author) {
		ok := edit != nil && edit.Grantee == ver.Author && edit.ItemID == ver.ItemID &&
			edit.V == ver.V-1 && edit.Rights == RightsEdit && inScope(st, ver.Scope, ver.Author)
		if !ok {
			return Version{}, fmt.Errorf("%w: author may not write this version", ErrNotAdmin)
		}
	}
	if len(ver.Shares) == 0 {
		return Version{}, fmt.Errorf("%w: no shares", ErrBadVersion)
	}
	for k := range ver.Shares {
		if !isScopeAdmin(st, ver.Scope, k) {
			return Version{}, fmt.Errorf("%w: share to a non-admin", ErrNotAdmin)
		}
	}
	return ver, nil
}
