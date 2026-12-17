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
// never modifies a State; use Clone before changing one by hand, and never
// write into a Group.Members map (clones share them; see Clone). The zero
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
	// Policy adds the §6.5 defaults. A deleted scope's policies stay (a
	// tombstone): a scope re-created under its name inherits them.
	Policies map[PolicyKey]Policy

	// Groups holds every group ever created, the deleted ones as
	// tombstones (Group.Deleted); the lookups (Group, ScopeGroups, ...)
	// return live groups only.
	Groups map[[16]byte]Group

	Nodes     []Node
	Witnesses []ed25519.PublicKey
	Quorum    uint8

	// trial is set on CheckProposal's copy only: sigs checks the
	// proposer's eligibility instead of the signatures, and records in
	// trialNeed the signers the rule demands (SigsNeeded).
	trial     bool
	trialNeed int
}

// Clone returns a copy that shares no mutable data with st, with two
// exceptions that keep Apply cheap. Member.Public key slices are shared:
// they come from a decoded body, are never written by this package, and
// must not be written by callers either (an X-Wing public key is 1216 bytes
// per member). Each Group.Members map is shared (P3-17): every rule that
// changes a group's members replaces the map with a changed copy, and a
// caller changing a clone by hand must do the same, never write into it.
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
	n.Groups = make(map[[16]byte]Group, len(st.Groups))
	maps.Copy(n.Groups, st.Groups) // member maps shared: see above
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

// CheckProposal reports whether a proposed entry of kind with body (built
// on st: its header names st's team, Seq and LastHash, and its proposer)
// would be accepted by Apply once enough other eligible admins co-sign it.
// It runs every rule of kind, exactly as Apply does, on a copy of st, with
// one difference: the signature check is reduced to "the proposer is
// eligible for this rule" (the entry is not signed yet). st is never
// modified and nothing else is touched. The agent calls it before the
// presence prompt of a proposal, so a change the rules refuse (a policy
// weakening, a removal that would leave a tier with fewer than k admins,
// a policy out of range) is refused without a prompt, without an audit
// record of an allowed proposal, and is never sent (final review I-3).
func CheckProposal(st *State, kind Kind, body []byte) error {
	_, err := trialApply(st, kind, body)
	return err
}

// SigsNeeded is the number of distinct signers an entry of kind with body
// (built on st, as for CheckProposal) needs on st: the count Apply would
// demand. It runs the same trial as CheckProposal, so it fails where
// CheckProposal does (an entry the rules refuse needs no count).
func SigsNeeded(st *State, kind Kind, body []byte) (int, error) {
	return trialApply(st, kind, body)
}

// trialApply runs every rule of kind on a trial copy of st (see
// CheckProposal) and returns the signers the rule demanded.
func trialApply(st *State, kind Kind, body []byte) (int, error) {
	if st == nil || st.Seq == 0 {
		return 0, rule("no verified state to check a proposal against")
	}
	if kind == KindGenesis {
		return 0, rule("genesis: exactly once")
	}
	ns := st.Clone()
	ns.trial, ns.trialNeed = true, 0
	if err := ns.apply(Entry{Kind: kind, Body: body}); err != nil {
		return 0, err
	}
	if ns.trialNeed == 0 { // every rule of a non-genesis kind calls sigs
		return 0, rule("%s: no signature rule ran", kind)
	}
	return ns.trialNeed, nil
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
	case e.Kind == KindGroupCreate:
		err = st.groupCreate(e)
	case e.Kind == KindGroupDelete:
		err = st.groupDelete(e)
	case e.Kind == KindGroupMembers:
		err = st.groupMembers(e)
	case e.Kind == KindEmergencyStop, e.Kind == KindEmergencyResume:
		// P6-1: the stop and its undoing need two team admins' security
		// keys (§9.1, §11.3), which this version cannot check. Refused
		// before the body or the signatures are read, here and so in
		// CheckProposal, Replay, every client and every witness.
		err = errf(ErrNeedsKeyCheck, "%s needs two team admins' security keys", e.Kind)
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

// SigsError is checkSigs's refusal of an entry whose signatures are all in
// order, eligible and valid, the proposer's among them, but too few: Have
// distinct signers of the Need the rule demands. It is the one refusal a
// pending entry outgrows by collecting co-signatures (PF3-1); every other
// fault is final. It unwraps to ErrRule.
type SigsError struct {
	What       string
	Have, Need int
}

func (e *SigsError) Error() string {
	return fmt.Sprintf("%s: needs %d distinct signers, has %d", e.What, e.Need, e.Have)
}

func (e *SigsError) Unwrap() error { return ErrRule }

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
// Any violation rejects the whole entry. A shortfall alone (every other
// check passed) is a *SigsError.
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
		return &SigsError{What: what, Have: len(e.Sigs), Need: need}
	}
	return nil
}

// sigs is checkSigs for a rule applied to st; on CheckProposal's trial
// copy it checks only that the proposer is eligible, and records need.
func (st *State) sigs(e Entry, eligible map[[32]byte]ed25519.PublicKey, proposer [32]byte, need int, what string) error {
	if st.trial {
		if _, ok := eligible[proposer]; !ok {
			return rule("%s: the proposer is not eligible for this rule", what)
		}
		st.trialNeed = need
		return nil
	}
	return checkSigs(e, eligible, proposer, need, what)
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
		Groups:      make(map[[16]byte]Group),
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
	if err := st.sigs(e, st.scopeAdminKeys(b.Scope), b.Proposer, 2, "member add"); err != nil {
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
// holders (R8). The member leaves every group of the scope, which re-keys
// each (P3-5). With an empty scope (R15): 2 distinct team admins remove a
// member who is in no scope (so in no group) and holds no admin role.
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
	if err := st.sigs(e, eligible, b.Proposer, 2, what); err != nil {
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
	if b.Scope != "" {
		if err := st.checkLeaveGroups(b.Key, b.Scope); err != nil {
			return err
		}
		st.leaveGroups(b.Key, b.Scope)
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
	if err := st.sigs(e, st.teamAdminKeys(), b.Proposer, 2, "scope admin"); err != nil {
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
	if err := st.sigs(e, st.teamAdminKeys(), b.Proposer, 2, "team admin"); err != nil {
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
// scope (no members, no scope admins, no live groups: P3-11). Deleting a
// scope keeps its policies in Policies (a tombstone, final review I-1, overturning P2-18's
// "deleting a scope drops its policies"): its items stay on the server,
// and team admins are admins of every scope, so a scope re-created under
// the same name must never start looser than the deleted one, or two team
// admins could weaken a policy (P2-4) by deleting and re-creating it. A
// re-created scope therefore inherits the policies, and its creation is
// refused if it would break P2-7 (fewer admins than an inherited k).
func (st *State) scope(e Entry) error {
	var b ScopeChange
	if err := openBody(st, e, &b, "scope"); err != nil {
		return err
	}
	if err := st.sigs(e, st.teamAdminKeys(), b.Proposer, 2, "scope"); err != nil {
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
		after := *st
		after.Scopes = maps.Clone(st.Scopes)
		after.Scopes[b.Scope] = make(map[[32]byte]bool)
		if err := after.checkOpenable("scope create"); err != nil {
			return err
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
	if len(st.ScopeGroups(b.Scope)) != 0 {
		return rule("scope delete: %q still has groups; delete them first", b.Scope)
	}
	delete(st.Scopes, b.Scope) // its policies stay (see above)
	return nil
}

// nodeSet: 2 distinct team admins.
func (st *State) nodeSet(e Entry) error {
	var b NodeSet
	if err := openBody(st, e, &b, "node set"); err != nil {
		return err
	}
	if err := st.sigs(e, st.teamAdminKeys(), b.Proposer, 2, "node set"); err != nil {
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
	if err := st.sigs(e, st.teamAdminKeys(), b.Proposer, 2, "witness set"); err != nil {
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
