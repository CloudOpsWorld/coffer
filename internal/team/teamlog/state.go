package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"coffer/internal/crypto/xwing"
	"coffer/internal/secmem"
	"coffer/internal/team/identity"
	"coffer/internal/team/wire"
)

// Member is a person in the team directory. Scopes is sorted.
type Member struct {
	Public identity.Public
	Name   string
	Scopes []string
}

// State is the team's governance state after a prefix of the log. Apply
// never modifies a State; use Clone before changing one by hand. The zero
// State is the state before genesis.
type State struct {
	TeamID    [16]byte
	Name      string
	KnockPort uint16
	Created   int64

	GenesisHash  [32]byte // EntryHash of the genesis entry
	Seq          uint64   // entries applied so far
	LastHash     [32]byte // EntryHash of the last entry applied
	WitnessEpoch uint64   // KindWitnessSet entries applied so far (CheckHead)

	Members    map[[32]byte]Member          // key id → member
	TeamAdmins map[[32]byte]bool            // key ids
	Scopes     map[string]map[[32]byte]bool // scope → its scope admins' key ids
	names      map[string][32]byte          // fold(Member.Name) → key id; derived from Members

	// Policies holds the explicit approval policies (KindPolicySet) only;
	// Policy adds the §6.5 defaults.
	Policies map[PolicyKey]Policy

	Nodes     []Node
	Witnesses []ed25519.PublicKey
	Quorum    uint8
}

// Clone returns a copy that shares no mutable data with st. Member.Public
// key slices are shared: they come from a decoded body, are never written
// by this package, and must not be written by callers either. Sharing them
// keeps Apply cheap (an X-Wing public key is 1216 bytes per member).
func (st *State) Clone() *State {
	n := *st
	n.Members = make(map[[32]byte]Member, len(st.Members))
	// The name index is rebuilt, not copied, so a State built by hand (or
	// decoded from a cache) still enforces unique names.
	n.names = make(map[string][32]byte, len(st.Members))
	for k, m := range st.Members {
		n.Members[k] = Member{Public: m.Public, Name: m.Name, Scopes: slices.Clone(m.Scopes)}
		n.names[fold(m.Name)] = k
	}
	n.TeamAdmins = make(map[[32]byte]bool, len(st.TeamAdmins))
	maps.Copy(n.TeamAdmins, st.TeamAdmins)
	n.Scopes = make(map[string]map[[32]byte]bool, len(st.Scopes))
	for s, as := range st.Scopes {
		c := make(map[[32]byte]bool, len(as))
		maps.Copy(c, as)
		n.Scopes[s] = c
	}
	n.Policies = make(map[PolicyKey]Policy, len(st.Policies))
	maps.Copy(n.Policies, st.Policies)
	n.Nodes = make([]Node, len(st.Nodes))
	for i, nd := range st.Nodes {
		n.Nodes[i] = Node{Key: bytes.Clone(nd.Key), Role: nd.Role, Addr: nd.Addr}
	}
	n.Witnesses = make([]ed25519.PublicKey, len(st.Witnesses))
	for i, w := range st.Witnesses {
		n.Witnesses[i] = bytes.Clone(w)
	}
	return &n
}

// errf builds every error in this package: base, then the formatted detail.
func errf(base error, format string, a ...any) error {
	return fmt.Errorf("%w: %s", base, fmt.Sprintf(format, a...))
}

func rule(format string, a ...any) error { return errf(ErrRule, format, a...) }

// unknownKind is the one error for a kind this version does not know, from
// both UnmarshalEntry and Apply.
func unknownKind(k Kind) error { return fmt.Errorf("%w: %w %d", ErrRule, ErrKind, k) }

// Replay applies entries from the empty state. It applies them in place
// to one State, so its cost grows with the log, not with log × team size.
func Replay(entries []Entry) (*State, error) {
	if len(entries) == 0 {
		return nil, rule("empty log has no genesis")
	}
	st := new(State)
	for i, e := range entries {
		if err := st.apply(e); err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
	}
	return st, nil
}

// Apply checks e against the §9.1 rules in force in st (nil or zero before
// genesis) and returns the new state. st is never modified.
func Apply(st *State, e Entry) (*State, error) {
	ns := new(State)
	if st != nil {
		ns = st.Clone()
	}
	if err := ns.apply(e); err != nil {
		return nil, err
	}
	return ns, nil
}

// apply checks e against the rules in force in st and, if it passes,
// applies it to st in place. Every rule reads st for all of its checks
// before its first write, but on error the caller must still discard st
// (Apply works on a clone; Replay returns no state).
func (st *State) apply(e Entry) error {
	var err error
	switch {
	case !e.Kind.Known():
		err = unknownKind(e.Kind)
	case st.Seq == 0 && e.Kind != KindGenesis:
		err = rule("the first entry must be genesis")
	case st.Seq == 0:
		err = st.genesis(e)
	case e.Kind == KindGenesis:
		err = rule("genesis: exactly once")
	case e.Kind == KindMemberAdd:
		err = st.memberAdd(e)
	case e.Kind == KindMemberRemove:
		err = st.memberRemove(e)
	case e.Kind == KindScopeAdminAdd, e.Kind == KindScopeAdminRemove:
		err = st.scopeAdmin(e)
	case e.Kind == KindTeamAdminAdd, e.Kind == KindTeamAdminRemove:
		err = st.teamAdmin(e)
	case e.Kind == KindScopeCreate, e.Kind == KindScopeDelete:
		err = st.scope(e)
	case e.Kind == KindNodeSet:
		err = st.nodeSet(e)
	case e.Kind == KindWitnessSet:
		err = st.witnessSet(e)
	case e.Kind == KindPolicySet:
		err = st.policySet(e)
	default:
		// Unreachable today (every known kind has a case), but it stays so
		// that a kind added to kindNames without a rule is refused, never
		// accepted without a check.
		err = unknownKind(e.Kind)
	}
	if err != nil {
		return err
	}
	st.Seq++
	st.LastHash = EntryHash(e.Kind, e.Body)
	return nil
}

// checkHeader binds the entry to this team and this exact log position.
func checkHeader(st *State, h Header) error {
	if h.TeamID != st.TeamID {
		return rule("header: entry is for another team")
	}
	if h.Seq != st.Seq {
		return rule("header: seq %d, want %d", h.Seq, st.Seq)
	}
	if h.Prev != st.LastHash {
		return rule("header: prev does not match the previous entry")
	}
	return nil
}

// body is an entry body: every body type embeds Header.
type body interface {
	Unmarshal([]byte) error
	hdr() Header
}

// openBody decodes e.Body into b and binds it to st's team and log position
// (checkHeader, the R7 replay protection).
func openBody(st *State, e Entry, b body, what string) error {
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("%s: malformed body: %v", what, err)
	}
	return checkHeader(st, b.hdr())
}

// checkSigs enforces the multi-signature rule. The signature list must be
// canonical, so that an entry has one encoding (and one Merkle leaf) per
// signer set:
//   - 1 to MaxSigs signatures;
//   - every signature under e.Kind's domain and over exactly e.Body (64-byte
//     signatures are enforced by the decoder and by Verify);
//   - signers strictly increasing by key id (so distinct);
//   - every signer in eligible, and every signature verifies against it;
//   - at least need signers, and the proposer is one of them.
//
// Any violation rejects the whole entry.
func checkSigs(e Entry, eligible map[[32]byte]ed25519.PublicKey, proposer [32]byte, need int, what string) error {
	if len(e.Sigs) == 0 || len(e.Sigs) > MaxSigs {
		return rule("%s: %d signatures", what, len(e.Sigs))
	}
	dom := e.Kind.Domain()
	proposerSigned := false
	for i, s := range e.Sigs {
		if s.Domain != dom {
			return rule("%s: signature under domain %q", what, s.Domain)
		}
		if !bytes.Equal(s.Body, e.Body) {
			return rule("%s: signature over a different body", what)
		}
		// Strictly increasing signers: this is what makes them distinct, so
		// len(e.Sigs) below counts distinct signers.
		if i > 0 && bytes.Compare(e.Sigs[i-1].Signer[:], s.Signer[:]) >= 0 {
			return rule("%s: signers not distinct and sorted by key id", what)
		}
		pub, ok := eligible[s.Signer]
		if !ok {
			return rule("%s: signer is not eligible for this rule", what)
		}
		if err := s.Verify(pub); err != nil {
			return rule("%s: bad signature: %v", what, err)
		}
		proposerSigned = proposerSigned || s.Signer == proposer
	}
	if !proposerSigned {
		return rule("%s: the proposer has not signed", what)
	}
	if len(e.Sigs) < need {
		return rule("%s: needs %d distinct signers, has %d", what, need, len(e.Sigs))
	}
	return nil
}

func (st *State) teamAdminKeys() map[[32]byte]ed25519.PublicKey {
	out := make(map[[32]byte]ed25519.PublicKey)
	for id := range st.TeamAdmins {
		out[id] = st.Members[id].Public.Sign
	}
	return out
}

// scopeAdminKeys is the admins of scope s: its scope admins plus team admins.
func (st *State) scopeAdminKeys(s string) map[[32]byte]ed25519.PublicKey {
	out := st.teamAdminKeys()
	for id := range st.Scopes[s] {
		out[id] = st.Members[id].Public.Sign
	}
	return out
}

// validText checks a team, member or scope name or a node address: valid
// UTF-8, not empty, no leading or trailing white space, and no control,
// format (bidi controls, zero-width and other invisible characters), line or
// paragraph separator characters (Unicode Cc, Cf, Zl, Zp), so that what an
// admin is shown is what they sign. ValidText is the same check, for the
// other places a name enters (a join request's name: proto.ValidName).
func ValidText(s string) bool { return validText(s) }

func validText(s string) bool {
	if s == "" || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
	})
}

// fold maps every rune of s to the smallest rune of its unicode.SimpleFold
// orbit, so fold(a) == fold(b) exactly when strings.EqualFold(a, b). Member
// and scope names must be unique under it. (There is no Unicode
// normalisation: that needs x/text, which is not vendored; the UI must show
// fingerprints next to names.)
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		return m
	}, s)
}

// encapsulates reports whether an X-Wing public key accepts an
// encapsulation (the FIPS 203 modulus check and a valid X25519 point), so a
// bad key is refused when a member is added instead of failing later inside
// other people's operations. The trial result is wiped and discarded.
func encapsulates(enc []byte) bool {
	ss, _, err := xwing.Encapsulate(enc)
	secmem.Wipe(ss)
	return err == nil
}

func samePublic(a, b identity.Public) bool {
	return bytes.Equal(a.Sign, b.Sign) && bytes.Equal(a.Enc, b.Enc)
}

// checkNetwork validates a node set and witness set together: at least one
// log node, known roles, 32-byte keys, no key repeated anywhere (so a node
// key can't double as a witness), a non-empty witness set and
// 1 ≤ quorum ≤ len(witnesses).
func checkNetwork(nodes []Node, wits []ed25519.PublicKey, quorum uint8) error {
	seen := make(map[[32]byte]bool)
	add := func(k ed25519.PublicKey) error {
		if !wire.ValidEd25519(k) {
			return rule("network: bad key (length, non-canonical or small order)")
		}
		id := wire.KeyID(k)
		if seen[id] {
			return rule("network: key listed twice")
		}
		seen[id] = true
		return nil
	}
	hasLog := false
	for _, n := range nodes {
		if n.Role < RoleFront || n.Role > RoleLog {
			return rule("node set: unknown role %d", n.Role)
		}
		if !validText(n.Addr) {
			return rule("node set: bad address")
		}
		if err := add(n.Key); err != nil {
			return err
		}
		hasLog = hasLog || n.Role == RoleLog
	}
	if !hasLog {
		return rule("node set: no log node")
	}
	if len(wits) == 0 {
		return rule("witness set: a team needs at least one witness")
	}
	for _, w := range wits {
		if err := add(w); err != nil {
			return err
		}
	}
	if quorum < 1 || int(quorum) > len(wits) {
		return rule("witness set: quorum %d with %d witnesses", quorum, len(wits))
	}
	return nil
}

// genesis fills the zero State st from a genesis entry.
func (st *State) genesis(e Entry) error {
	var g Genesis
	if err := g.Unmarshal(e.Body); err != nil {
		return rule("genesis: malformed body: %v", err)
	}
	if g.Seq != 0 || g.Prev != ([32]byte{}) {
		return rule("genesis: seq and prev must be zero")
	}
	if g.TeamID == ([16]byte{}) {
		return rule("genesis: zero team id")
	}
	if g.KnockPort == 0 {
		return rule("genesis: zero knock port")
	}
	if !validText(g.Name) {
		return rule("genesis: bad team name")
	}
	founders := make(map[[32]byte]ed25519.PublicKey)
	for _, f := range g.Founders {
		if !f.Public.Valid() || !validText(f.Name) || !encapsulates(f.Public.Enc) {
			return rule("genesis: bad founder")
		}
		founders[wire.KeyID(f.Public.Sign)] = f.Public.Sign
	}
	if len(founders) != 2 || fold(g.Founders[0].Name) == fold(g.Founders[1].Name) {
		return rule("genesis: the two founders must be distinct, with distinct names")
	}
	if err := checkNetwork(g.Nodes, g.Witnesses, g.Quorum); err != nil {
		return err
	}
	if err := checkSigs(e, founders, g.Proposer, 2, "genesis"); err != nil {
		return err
	}
	*st = State{
		GenesisHash: EntryHash(KindGenesis, e.Body),
		TeamID:      g.TeamID,
		Name:        g.Name,
		KnockPort:   g.KnockPort,
		Created:     g.Created,
		Members:     make(map[[32]byte]Member),
		TeamAdmins:  make(map[[32]byte]bool),
		Scopes:      make(map[string]map[[32]byte]bool),
		names:       make(map[string][32]byte),
		Policies:    make(map[PolicyKey]Policy),
		Nodes:       g.Nodes,
		Witnesses:   g.Witnesses,
		Quorum:      g.Quorum,
	}
	for _, f := range g.Founders {
		id := wire.KeyID(f.Public.Sign)
		st.Members[id] = Member{Public: f.Public, Name: f.Name, Scopes: []string{}}
		st.TeamAdmins[id] = true
		st.names[fold(f.Name)] = id
	}
	// The decoded body shares nothing with e.Body (wire.Dec copies every
	// byte string), so st needs no Clone.
	return nil
}

// isAdmin reports whether id holds any admin role.
func (st *State) isAdmin(id [32]byte) bool {
	if st.TeamAdmins[id] {
		return true
	}
	for _, as := range st.Scopes {
		if as[id] {
			return true
		}
	}
	return false
}

// memberAdd: 2 distinct admins of the scope (team admins count).
func (st *State) memberAdd(e Entry) error {
	var b MemberAdd
	if err := openBody(st, e, &b, "member add"); err != nil {
		return err
	}
	if _, ok := st.Scopes[b.Scope]; !ok {
		return rule("member add: no scope %q", b.Scope)
	}
	if !b.Member.Valid() || !validText(b.Name) {
		return rule("member add: bad member")
	}
	if err := checkSigs(e, st.scopeAdminKeys(b.Scope), b.Proposer, 2, "member add"); err != nil {
		return err
	}
	id := wire.KeyID(b.Member.Sign)
	m, ok := st.Members[id]
	if ok {
		if !samePublic(m.Public, b.Member) || m.Name != b.Name {
			return rule("member add: key id already belongs to a different identity")
		}
		if slices.Contains(m.Scopes, b.Scope) {
			return rule("member add: already in scope %q", b.Scope)
		}
	} else {
		if !encapsulates(b.Member.Enc) {
			return rule("member add: the encryption key does not accept an encapsulation")
		}
		if _, taken := st.names[fold(b.Name)]; taken {
			return rule("member add: name %q is taken (names compare case-insensitively)", b.Name)
		}
		m = Member{Public: b.Member, Name: b.Name}
		st.names[fold(b.Name)] = id
	}
	m.Scopes = append(m.Scopes, b.Scope) // st is not shared: Apply cloned it
	slices.Sort(m.Scopes)
	st.Members[id] = m
	return nil
}

// memberRemove: 2 distinct admins of the scope; refused for admin-role
// holders (R8). With an empty scope (R15): 2 distinct team admins remove a
// member who is in no scope and holds no admin role.
func (st *State) memberRemove(e Entry) error {
	var b MemberRemove
	if err := openBody(st, e, &b, "member remove"); err != nil {
		return err
	}
	eligible, what := st.teamAdminKeys(), "member remove (team)"
	if b.Scope != "" {
		if _, ok := st.Scopes[b.Scope]; !ok {
			return rule("member remove: no scope %q", b.Scope)
		}
		eligible, what = st.scopeAdminKeys(b.Scope), "member remove"
	}
	if err := checkSigs(e, eligible, b.Proposer, 2, what); err != nil {
		return err
	}
	m, ok := st.Members[b.Key]
	switch {
	case b.Scope == "" && !ok:
		return rule("member remove (team): not a member")
	case b.Scope == "" && len(m.Scopes) != 0:
		return rule("member remove (team): member is still in a scope")
	case b.Scope != "" && (!ok || !slices.Contains(m.Scopes, b.Scope)):
		return rule("member remove: not a member of scope %q", b.Scope)
	}
	if st.isAdmin(b.Key) {
		return rule("member remove: member holds an admin role; remove the role first")
	}
	m.Scopes = slices.DeleteFunc(m.Scopes, func(s string) bool { return s == b.Scope })
	if len(m.Scopes) == 0 {
		delete(st.Members, b.Key) // R8 guarantees no admin role remains
		if f := fold(m.Name); st.names[f] == b.Key {
			delete(st.names, f)
		}
	} else {
		st.Members[b.Key] = m
	}
	return nil
}

// scopeAdmin: 2 distinct team admins.
func (st *State) scopeAdmin(e Entry) error {
	var b ScopeAdminChange
	if err := openBody(st, e, &b, "scope admin"); err != nil {
		return err
	}
	if err := checkSigs(e, st.teamAdminKeys(), b.Proposer, 2, "scope admin"); err != nil {
		return err
	}
	as, ok := st.Scopes[b.Scope]
	if !ok {
		return rule("scope admin: no scope %q", b.Scope)
	}
	if e.Kind == KindScopeAdminAdd {
		if _, ok := st.Members[b.Key]; !ok {
			return rule("scope admin add: not a member")
		}
		if as[b.Key] {
			return rule("scope admin add: already an admin of %q", b.Scope)
		}
		as[b.Key] = true
		return nil
	}
	if !as[b.Key] {
		return rule("scope admin remove: not an admin of %q", b.Scope)
	}
	after := *st
	after.Scopes = maps.Clone(st.Scopes)
	after.Scopes[b.Scope] = maps.Clone(as)
	delete(after.Scopes[b.Scope], b.Key)
	if err := after.checkOpenable("scope admin remove"); err != nil {
		return err
	}
	delete(as, b.Key) // membership is unchanged (R13)
	return nil
}

// teamAdmin: 2 distinct team admins; never fewer than 2 team admins.
func (st *State) teamAdmin(e Entry) error {
	var b TeamAdminChange
	if err := openBody(st, e, &b, "team admin"); err != nil {
		return err
	}
	if err := checkSigs(e, st.teamAdminKeys(), b.Proposer, 2, "team admin"); err != nil {
		return err
	}
	if e.Kind == KindTeamAdminAdd {
		if _, ok := st.Members[b.Key]; !ok {
			return rule("team admin add: not a member")
		}
		if st.TeamAdmins[b.Key] {
			return rule("team admin add: already a team admin")
		}
		st.TeamAdmins[b.Key] = true
		return nil
	}
	if !st.TeamAdmins[b.Key] {
		return rule("team admin remove: not a team admin")
	}
	if len(st.TeamAdmins) <= 2 {
		return rule("team admin remove: a team can never have fewer than 2 team admins")
	}
	after := *st
	after.TeamAdmins = maps.Clone(st.TeamAdmins)
	delete(after.TeamAdmins, b.Key)
	if err := after.checkOpenable("team admin remove"); err != nil {
		return err
	}
	delete(st.TeamAdmins, b.Key) // membership is unchanged (R13)
	return nil
}

// scope: create or delete, 2 distinct team admins. Delete needs an empty
// scope (no members, no scope admins).
func (st *State) scope(e Entry) error {
	var b ScopeChange
	if err := openBody(st, e, &b, "scope"); err != nil {
		return err
	}
	if err := checkSigs(e, st.teamAdminKeys(), b.Proposer, 2, "scope"); err != nil {
		return err
	}
	_, exists := st.Scopes[b.Scope]
	if e.Kind == KindScopeCreate {
		if !validText(b.Scope) {
			return rule("scope create: bad name")
		}
		for s := range st.Scopes { // few scopes: a scan is fine
			if strings.EqualFold(s, b.Scope) {
				return rule("scope create: %q exists (names compare case-insensitively)", s)
			}
		}
		st.Scopes[b.Scope] = make(map[[32]byte]bool)
		return nil
	}
	if !exists {
		return rule("scope delete: no scope %q", b.Scope)
	}
	if len(st.Scopes[b.Scope]) != 0 {
		return rule("scope delete: %q still has scope admins", b.Scope)
	}
	for _, m := range st.Members {
		if slices.Contains(m.Scopes, b.Scope) {
			return rule("scope delete: %q still has members", b.Scope)
		}
	}
	delete(st.Scopes, b.Scope)
	maps.DeleteFunc(st.Policies, func(k PolicyKey, _ Policy) bool { return k.Scope == b.Scope }) // P2-18
	return nil
}

// nodeSet: 2 distinct team admins.
func (st *State) nodeSet(e Entry) error {
	var b NodeSet
	if err := openBody(st, e, &b, "node set"); err != nil {
		return err
	}
	if err := checkSigs(e, st.teamAdminKeys(), b.Proposer, 2, "node set"); err != nil {
		return err
	}
	if err := checkNetwork(b.Nodes, st.Witnesses, st.Quorum); err != nil {
		return err
	}
	st.Nodes = b.Nodes
	return nil
}

// witnessSet: 2 distinct team admins; lowering the quorum needs security
// keys (§9.1), which this version cannot check, so it is refused.
func (st *State) witnessSet(e Entry) error {
	var b WitnessSet
	if err := openBody(st, e, &b, "witness set"); err != nil {
		return err
	}
	if err := checkSigs(e, st.teamAdminKeys(), b.Proposer, 2, "witness set"); err != nil {
		return err
	}
	if err := checkNetwork(st.Nodes, b.Witnesses, b.Quorum); err != nil {
		return err
	}
	if b.Quorum < st.Quorum {
		return errf(ErrNeedsKeyCheck, "witness set: lowering the quorum from %d to %d", st.Quorum, b.Quorum)
	}
	st.Witnesses = b.Witnesses
	st.Quorum = b.Quorum
	st.WitnessEpoch++
	return nil
}

// ---- approval policy (§6.5) ----

// Policy is the approval policy of one (scope, tier): the approving admins
// needed, the grant ceiling in seconds (0 = until revoked) and whether a
// request must give a reason.
type Policy struct {
	K              uint8
	Ceiling        uint64
	ReasonRequired bool
}

// PolicyKey names a (scope, tier).
type PolicyKey struct {
	Scope string
	Tier  uint8
}

// DefaultPolicy is the §6.5 default for tier; the zero Policy for an
// unknown tier.
func DefaultPolicy(tier uint8) Policy {
	switch tier {
	case TierStandard:
		return Policy{K: 1, Ceiling: 0, ReasonRequired: false}
	case TierSensitive:
		return Policy{K: 1, Ceiling: SensitiveMaxCeiling, ReasonRequired: true}
	case TierTop:
		return Policy{K: 2, Ceiling: 24 * 3600, ReasonRequired: true}
	}
	return Policy{}
}

// Policy is the effective policy of (scope, tier): the explicit entry, or
// else the default.
func (st *State) Policy(scope string, tier uint8) Policy {
	if p, ok := st.Policies[PolicyKey{scope, tier}]; ok {
		return p
	}
	return DefaultPolicy(tier)
}

func tierName(tier uint8) string {
	switch tier {
	case TierStandard:
		return "standard"
	case TierSensitive:
		return "sensitive"
	case TierTop:
		return "top"
	}
	return fmt.Sprintf("tier %d", tier)
}

// ScopeAdmins is the admins of scope: its scope admins plus the team
// admins, each a member, once each, sorted by key id. It is nil for a scope
// that does not exist. This is the one definition of a scope's admins (the
// N of §6.5 and the share holders of P2-13).
func (st *State) ScopeAdmins(scope string) [][32]byte {
	as, ok := st.Scopes[scope]
	if !ok {
		return nil
	}
	out := make([][32]byte, 0, len(st.TeamAdmins)+len(as))
	add := func(id [32]byte) {
		if _, member := st.Members[id]; member {
			out = append(out, id)
		}
	}
	for id := range st.TeamAdmins {
		add(id)
	}
	for id := range as {
		if !st.TeamAdmins[id] {
			add(id)
		}
	}
	slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	return out
}

// openTiers are the tiers whose policies this version enforces.
var openTiers = []uint8{TierStandard, TierSensitive}

// StuckTier is a (scope, tier) that accepts no new approvals: it has fewer
// than K+1 admins (§6.5, P2-7).
type StuckTier struct {
	Scope  string
	Tier   uint8
	Admins int
	K      int
}

// Stuck lists every stuck (scope, standard or sensitive) tier, sorted by
// scope and then tier.
func (st *State) Stuck() []StuckTier {
	var out []StuckTier
	for _, s := range slices.Sorted(maps.Keys(st.Scopes)) {
		n := len(st.ScopeAdmins(s))
		for _, tier := range openTiers {
			if k := int(st.Policy(s, tier).K); n < k+1 {
				out = append(out, StuckTier{Scope: s, Tier: tier, Admins: n, K: k})
			}
		}
	}
	return out
}

// Approvable reports whether (scope, tier) accepts new approvals: the
// scope exists, the tier is standard or sensitive, and the scope has at
// least k+1 admins. Top is never approvable in this version (its policy
// is not implemented, and §6.5 counts only admins with security keys).
func (st *State) Approvable(scope string, tier uint8) bool {
	if _, ok := st.Scopes[scope]; !ok || !slices.Contains(openTiers, tier) {
		return false
	}
	return len(st.ScopeAdmins(scope)) >= int(st.Policy(scope, tier).K)+1
}

// checkOpenable refuses a state in which any scope's standard or sensitive
// tier has fewer than k admins (P2-7). Rules call it on a copy of st with
// the change made, before writing to st.
func (st *State) checkOpenable(what string) error {
	for _, s := range slices.Sorted(maps.Keys(st.Scopes)) {
		n := len(st.ScopeAdmins(s))
		for _, tier := range openTiers {
			if k := st.Policy(s, tier).K; n < int(k) {
				return rule("%s: scope %q %s would have %d admins, fewer than its k = %d", what, s, tierName(tier), n, k)
			}
		}
	}
	return nil
}

// checkPolicyRange checks a policy's fields for tier (P2-18): k ≥ 1; a
// ceiling of 0 (until revoked) only for standard, otherwise at least
// MinCeiling, and for sensitive at most SensitiveMaxCeiling.
func checkPolicyRange(tier uint8, p Policy) error {
	if p.K < 1 {
		return rule("policy set: k must be at least 1")
	}
	switch {
	case p.Ceiling == 0 && tier == TierStandard:
	case p.Ceiling == 0:
		return rule("policy set: only standard may have no ceiling")
	case p.Ceiling < MinCeiling:
		return rule("policy set: ceiling %d s is under %d s", p.Ceiling, MinCeiling)
	case tier == TierSensitive && p.Ceiling > SensitiveMaxCeiling:
		return rule("policy set: sensitive ceiling %d s is over %d s", p.Ceiling, SensitiveMaxCeiling)
	}
	return nil
}

// weakening names the first way next is weaker than cur, or "" if it is
// not weaker in any field. A ceiling of 0 (until revoked) is the longest.
func weakening(cur, next Policy) string {
	ceil := func(c uint64) uint64 {
		if c == 0 {
			return ^uint64(0)
		}
		return c
	}
	switch {
	case next.K < cur.K:
		return fmt.Sprintf("lowering k from %d to %d", cur.K, next.K)
	case ceil(next.Ceiling) > ceil(cur.Ceiling):
		return "lengthening the ceiling"
	case cur.ReasonRequired && !next.ReasonRequired:
		return "dropping the reason requirement"
	}
	return ""
}

// policySet: 2 distinct team admins; standard or sensitive of an existing
// scope; strengthening only (weakening needs security keys, §9.1, which
// this version cannot check); 1 ≤ k ≤ N−1 (P2-4, P2-18).
func (st *State) policySet(e Entry) error {
	var b PolicySet
	if err := openBody(st, e, &b, "policy set"); err != nil {
		return err
	}
	if err := checkSigs(e, st.teamAdminKeys(), b.Proposer, 2, "policy set"); err != nil {
		return err
	}
	if _, ok := st.Scopes[b.Scope]; !ok {
		return rule("policy set: no scope %q", b.Scope)
	}
	switch b.Tier {
	case TierStandard, TierSensitive:
	case TierTop:
		return errf(ErrNotImplemented, "policy set: the top tier")
	default:
		return rule("policy set: unknown tier %d", b.Tier)
	}
	next := Policy{K: b.K, Ceiling: b.Ceiling, ReasonRequired: b.ReasonRequired}
	if err := checkPolicyRange(b.Tier, next); err != nil {
		return err
	}
	cur := st.Policy(b.Scope, b.Tier)
	if w := weakening(cur, next); w != "" {
		return errf(ErrNeedsKeyCheck, "policy set: %s for scope %q %s", w, b.Scope, tierName(b.Tier))
	}
	if next == cur {
		return rule("policy set: no change")
	}
	if n := len(st.ScopeAdmins(b.Scope)); int(next.K) > n-1 {
		return rule("policy set: k %d needs at least %d admins of scope %q, has %d", next.K, int(next.K)+1, b.Scope, n)
	}
	key := PolicyKey{b.Scope, b.Tier}
	after := *st
	after.Policies = maps.Clone(st.Policies)
	if after.Policies == nil {
		after.Policies = make(map[PolicyKey]Policy)
	}
	after.Policies[key] = next
	if err := after.checkOpenable("policy set"); err != nil {
		return err
	}
	st.Policies[key] = next // st is not shared: Apply cloned it
	return nil
}
