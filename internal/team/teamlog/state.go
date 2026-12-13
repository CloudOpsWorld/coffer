package teamlog

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"slices"
	"unicode/utf8"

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
// never modifies a State; use Clone before changing one by hand.
type State struct {
	TeamID    [16]byte
	Name      string
	KnockPort uint16
	Created   int64

	Seq      uint64   // entries applied so far
	LastHash [32]byte // EntryHash of the last entry applied

	Members    map[[32]byte]Member          // key id → member
	TeamAdmins map[[32]byte]bool            // key ids
	Scopes     map[string]map[[32]byte]bool // scope → its scope admins' key ids

	Nodes     []Node
	Witnesses []ed25519.PublicKey
	Quorum    uint8
}

// Clone returns a deep copy.
func (st *State) Clone() *State {
	n := *st
	n.Members = make(map[[32]byte]Member, len(st.Members))
	for k, m := range st.Members {
		n.Members[k] = Member{
			Public: identity.Public{Sign: bytes.Clone(m.Public.Sign), Enc: bytes.Clone(m.Public.Enc)},
			Name:   m.Name,
			Scopes: slices.Clone(m.Scopes),
		}
	}
	n.TeamAdmins = make(map[[32]byte]bool, len(st.TeamAdmins))
	for k, v := range st.TeamAdmins {
		n.TeamAdmins[k] = v
	}
	n.Scopes = make(map[string]map[[32]byte]bool, len(st.Scopes))
	for s, as := range st.Scopes {
		c := make(map[[32]byte]bool, len(as))
		for k, v := range as {
			c[k] = v
		}
		n.Scopes[s] = c
	}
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

func rule(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRule, fmt.Sprintf(format, a...))
}

// Replay applies entries from the empty state.
func Replay(entries []Entry) (*State, error) {
	if len(entries) == 0 {
		return nil, rule("empty log has no genesis")
	}
	var st *State
	for i, e := range entries {
		ns, err := Apply(st, e)
		if err != nil {
			return nil, fmt.Errorf("entry %d: %w", i, err)
		}
		st = ns
	}
	return st, nil
}

// Apply checks e against the §9.1 rules in force in st (nil before genesis)
// and returns the new state. st is never modified.
func Apply(st *State, e Entry) (*State, error) {
	if !e.Kind.Known() {
		return nil, rule("unknown entry kind %d", e.Kind)
	}
	if st == nil {
		if e.Kind != KindGenesis {
			return nil, rule("the first entry must be genesis")
		}
		return applyGenesis(e)
	}
	if e.Kind == KindGenesis {
		return nil, rule("genesis: exactly once")
	}
	ns := st.Clone()
	var err error
	switch e.Kind {
	case KindMemberAdd:
		err = ns.memberAdd(st, e)
	case KindMemberRemove:
		err = ns.memberRemove(st, e)
	case KindScopeAdminAdd, KindScopeAdminRemove:
		err = ns.scopeAdmin(st, e)
	case KindTeamAdminAdd, KindTeamAdminRemove:
		err = ns.teamAdmin(st, e)
	case KindScopeCreate, KindScopeDelete:
		err = ns.scope(st, e)
	case KindNodeSet:
		err = ns.nodeSet(st, e)
	case KindWitnessSet:
		err = ns.witnessSet(st, e)
	default:
		err = rule("unknown entry kind %d", e.Kind)
	}
	if err != nil {
		return nil, err
	}
	ns.Seq = st.Seq + 1
	ns.LastHash = EntryHash(e.Kind, e.Body)
	return ns, nil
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

// countSigs enforces the multi-signature rule. The signature list must be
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
func countSigs(e Entry, eligible map[[32]byte]ed25519.PublicKey, proposer [32]byte, need int, what string) error {
	if len(e.Sigs) == 0 || len(e.Sigs) > MaxSigs {
		return rule("%s: %d signatures", what, len(e.Sigs))
	}
	dom := e.Kind.Domain()
	counted := make(map[[32]byte]bool)
	for i, s := range e.Sigs {
		if s.Domain != dom {
			return rule("%s: signature under domain %q", what, s.Domain)
		}
		if !bytes.Equal(s.Body, e.Body) {
			return rule("%s: signature over a different body", what)
		}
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
		counted[s.Signer] = true
	}
	if !counted[proposer] {
		return rule("%s: the proposer has not signed", what)
	}
	if len(counted) < need {
		return rule("%s: needs %d distinct signers, has %d", what, need, len(counted))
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

func validText(s string) bool { return s != "" && utf8.ValidString(s) }

func validPublic(p identity.Public) bool {
	_, err := identity.UnmarshalPublic(p.Marshal())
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
		if len(k) != ed25519.PublicKeySize {
			return rule("network: bad key length")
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

func applyGenesis(e Entry) (*State, error) {
	var g Genesis
	if err := g.Unmarshal(e.Body); err != nil {
		return nil, rule("genesis: malformed body: %v", err)
	}
	if g.Seq != 0 || g.Prev != ([32]byte{}) {
		return nil, rule("genesis: seq and prev must be zero")
	}
	if g.TeamID == ([16]byte{}) {
		return nil, rule("genesis: zero team id")
	}
	if g.KnockPort == 0 {
		return nil, rule("genesis: zero knock port")
	}
	if !validText(g.Name) {
		return nil, rule("genesis: bad team name")
	}
	founders := make(map[[32]byte]ed25519.PublicKey)
	for _, f := range g.Founders {
		if !validPublic(f.Public) || !validText(f.Name) {
			return nil, rule("genesis: bad founder")
		}
		founders[wire.KeyID(f.Public.Sign)] = f.Public.Sign
	}
	if len(founders) != 2 {
		return nil, rule("genesis: the two founders must be distinct")
	}
	if err := checkNetwork(g.Nodes, g.Witnesses, g.Quorum); err != nil {
		return nil, err
	}
	if err := countSigs(e, founders, g.Proposer, 2, "genesis"); err != nil {
		return nil, err
	}
	st := &State{
		TeamID:     g.TeamID,
		Name:       g.Name,
		KnockPort:  g.KnockPort,
		Created:    g.Created,
		Members:    make(map[[32]byte]Member),
		TeamAdmins: make(map[[32]byte]bool),
		Scopes:     make(map[string]map[[32]byte]bool),
		Nodes:      g.Nodes,
		Witnesses:  g.Witnesses,
		Quorum:     g.Quorum,
	}
	for _, f := range g.Founders {
		id := wire.KeyID(f.Public.Sign)
		st.Members[id] = Member{Public: f.Public, Name: f.Name, Scopes: []string{}}
		st.TeamAdmins[id] = true
	}
	st.Seq = 1
	st.LastHash = EntryHash(KindGenesis, e.Body)
	// Return a deep copy so the state shares nothing with the decoded body.
	return st.Clone(), nil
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
func (ns *State) memberAdd(st *State, e Entry) error {
	var b MemberAdd
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("member add: malformed body: %v", err)
	}
	if err := checkHeader(st, b.Header); err != nil {
		return err
	}
	if _, ok := st.Scopes[b.Scope]; !ok {
		return rule("member add: no scope %q", b.Scope)
	}
	if !validPublic(b.Member) || !validText(b.Name) {
		return rule("member add: bad member")
	}
	if err := countSigs(e, st.scopeAdminKeys(b.Scope), b.Proposer, 2, "member add"); err != nil {
		return err
	}
	id := wire.KeyID(b.Member.Sign)
	m, ok := ns.Members[id]
	if ok {
		if !samePublic(m.Public, b.Member) || m.Name != b.Name {
			return rule("member add: key id already belongs to a different identity")
		}
		if slices.Contains(m.Scopes, b.Scope) {
			return rule("member add: already in scope %q", b.Scope)
		}
	} else {
		m = Member{Public: b.Member, Name: b.Name}
	}
	m.Scopes = append(slices.Clone(m.Scopes), b.Scope)
	slices.Sort(m.Scopes)
	ns.Members[id] = m
	return nil
}

// memberRemove: 2 distinct admins of the scope; refused for admin-role
// holders (R8). With an empty scope (R15): 2 distinct team admins remove a
// member who is in no scope and holds no admin role.
func (ns *State) memberRemove(st *State, e Entry) error {
	var b MemberRemove
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("member remove: malformed body: %v", err)
	}
	if err := checkHeader(st, b.Header); err != nil {
		return err
	}
	if b.Scope == "" {
		if err := countSigs(e, st.teamAdminKeys(), b.Proposer, 2, "member remove (team)"); err != nil {
			return err
		}
		m, ok := ns.Members[b.Key]
		if !ok {
			return rule("member remove (team): not a member")
		}
		if len(m.Scopes) != 0 {
			return rule("member remove (team): member is still in a scope")
		}
		if st.isAdmin(b.Key) {
			return rule("member remove: member holds an admin role; remove the role first")
		}
		delete(ns.Members, b.Key)
		return nil
	}
	if _, ok := st.Scopes[b.Scope]; !ok {
		return rule("member remove: no scope %q", b.Scope)
	}
	if err := countSigs(e, st.scopeAdminKeys(b.Scope), b.Proposer, 2, "member remove"); err != nil {
		return err
	}
	m, ok := ns.Members[b.Key]
	if !ok || !slices.Contains(m.Scopes, b.Scope) {
		return rule("member remove: not a member of scope %q", b.Scope)
	}
	if st.isAdmin(b.Key) {
		return rule("member remove: member holds an admin role; remove the role first")
	}
	m.Scopes = slices.DeleteFunc(slices.Clone(m.Scopes), func(s string) bool { return s == b.Scope })
	if len(m.Scopes) == 0 {
		delete(ns.Members, b.Key) // R8 guarantees no admin role remains
	} else {
		ns.Members[b.Key] = m
	}
	return nil
}

// scopeAdmin: 2 distinct team admins.
func (ns *State) scopeAdmin(st *State, e Entry) error {
	var b ScopeAdminChange
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("scope admin: malformed body: %v", err)
	}
	if err := checkHeader(st, b.Header); err != nil {
		return err
	}
	if err := countSigs(e, st.teamAdminKeys(), b.Proposer, 2, "scope admin"); err != nil {
		return err
	}
	as, ok := ns.Scopes[b.Scope]
	if !ok {
		return rule("scope admin: no scope %q", b.Scope)
	}
	if e.Kind == KindScopeAdminAdd {
		if _, ok := ns.Members[b.Key]; !ok {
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
	delete(as, b.Key) // membership is unchanged (R13)
	return nil
}

// teamAdmin: 2 distinct team admins; never fewer than 2 team admins.
func (ns *State) teamAdmin(st *State, e Entry) error {
	var b TeamAdminChange
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("team admin: malformed body: %v", err)
	}
	if err := checkHeader(st, b.Header); err != nil {
		return err
	}
	if err := countSigs(e, st.teamAdminKeys(), b.Proposer, 2, "team admin"); err != nil {
		return err
	}
	if e.Kind == KindTeamAdminAdd {
		if _, ok := ns.Members[b.Key]; !ok {
			return rule("team admin add: not a member")
		}
		if ns.TeamAdmins[b.Key] {
			return rule("team admin add: already a team admin")
		}
		ns.TeamAdmins[b.Key] = true
		return nil
	}
	if !ns.TeamAdmins[b.Key] {
		return rule("team admin remove: not a team admin")
	}
	if len(ns.TeamAdmins) <= 2 {
		return rule("team admin remove: a team can never have fewer than 2 team admins")
	}
	delete(ns.TeamAdmins, b.Key) // membership is unchanged (R13)
	return nil
}

// scope: create or delete, 2 distinct team admins. Delete needs an empty
// scope (no members, no scope admins).
func (ns *State) scope(st *State, e Entry) error {
	var b ScopeChange
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("scope: malformed body: %v", err)
	}
	if err := checkHeader(st, b.Header); err != nil {
		return err
	}
	if err := countSigs(e, st.teamAdminKeys(), b.Proposer, 2, "scope"); err != nil {
		return err
	}
	_, exists := ns.Scopes[b.Scope]
	if e.Kind == KindScopeCreate {
		if !validText(b.Scope) {
			return rule("scope create: bad name")
		}
		if exists {
			return rule("scope create: %q exists", b.Scope)
		}
		ns.Scopes[b.Scope] = make(map[[32]byte]bool)
		return nil
	}
	if !exists {
		return rule("scope delete: no scope %q", b.Scope)
	}
	if len(ns.Scopes[b.Scope]) != 0 {
		return rule("scope delete: %q still has scope admins", b.Scope)
	}
	for _, m := range ns.Members {
		if slices.Contains(m.Scopes, b.Scope) {
			return rule("scope delete: %q still has members", b.Scope)
		}
	}
	delete(ns.Scopes, b.Scope)
	return nil
}

// nodeSet: 2 distinct team admins.
func (ns *State) nodeSet(st *State, e Entry) error {
	var b NodeSet
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("node set: malformed body: %v", err)
	}
	if err := checkHeader(st, b.Header); err != nil {
		return err
	}
	if err := countSigs(e, st.teamAdminKeys(), b.Proposer, 2, "node set"); err != nil {
		return err
	}
	if err := checkNetwork(b.Nodes, st.Witnesses, st.Quorum); err != nil {
		return err
	}
	ns.Nodes = b.Nodes
	return nil
}

// witnessSet: 2 distinct team admins; lowering the quorum needs security
// keys (§9.1), which this version cannot check, so it is refused.
func (ns *State) witnessSet(st *State, e Entry) error {
	var b WitnessSet
	if err := b.Unmarshal(e.Body); err != nil {
		return rule("witness set: malformed body: %v", err)
	}
	if err := checkHeader(st, b.Header); err != nil {
		return err
	}
	if err := countSigs(e, st.teamAdminKeys(), b.Proposer, 2, "witness set"); err != nil {
		return err
	}
	if err := checkNetwork(st.Nodes, b.Witnesses, b.Quorum); err != nil {
		return err
	}
	if b.Quorum < st.Quorum {
		return fmt.Errorf("%w: witness set: lowering the quorum from %d to %d", ErrNeedsKeyCheck, st.Quorum, b.Quorum)
	}
	ns.Witnesses = b.Witnesses
	ns.Quorum = b.Quorum
	return nil
}

// CheckHead accepts a co-signed tree head only if it is for this team, the
// server signature is by a node-set key with the log role, and at least
// Quorum distinct witness-set keys signed the same head.
//
// st must be the state as of the head's size, i.e. after replaying exactly
// Head.Size entries: its node set, witness set and quorum are the ones that
// apply. CheckHead checks signatures only. Relating Head.Size to anything,
// refusing rollback to an older head, and verifying inclusion and
// consistency proofs (merkle.VerifyInclusion / VerifyConsistency against
// previously accepted heads) are the caller's job.
func (st *State) CheckHead(ch CoSigned) error {
	if ch.Head.TeamID != st.TeamID {
		return fmt.Errorf("%w: head is for another team", ErrHead)
	}
	want := ch.Head.Marshal()
	check := func(s wire.Signed) error {
		if s.Domain != HeadDomain {
			return fmt.Errorf("%w: signature under domain %q", ErrHead, s.Domain)
		}
		if !bytes.Equal(s.Body, want) {
			return fmt.Errorf("%w: signature over a different head", ErrHead)
		}
		return nil
	}
	if err := check(ch.Server); err != nil {
		return err
	}
	var server ed25519.PublicKey
	for _, n := range st.Nodes {
		if n.Role == RoleLog && wire.KeyID(n.Key) == ch.Server.Signer {
			server = n.Key
			break
		}
	}
	if server == nil {
		return fmt.Errorf("%w: server signer is not a log node", ErrHead)
	}
	if err := ch.Server.Verify(server); err != nil {
		return fmt.Errorf("%w: server signature: %v", ErrHead, err)
	}
	if len(ch.Witnesses) > maxWitnesses*2 {
		return fmt.Errorf("%w: too many witness signatures", ErrHead)
	}
	wits := make(map[[32]byte]ed25519.PublicKey, len(st.Witnesses))
	for _, w := range st.Witnesses {
		wits[wire.KeyID(w)] = w
	}
	counted := make(map[[32]byte]bool)
	for _, s := range ch.Witnesses {
		if err := check(s); err != nil {
			return err
		}
		pub, ok := wits[s.Signer]
		if !ok {
			continue
		}
		if err := s.Verify(pub); err != nil {
			return fmt.Errorf("%w: witness signature: %v", ErrHead, err)
		}
		counted[s.Signer] = true
	}
	if len(counted) < int(st.Quorum) || len(counted) == 0 {
		return fmt.Errorf("%w: %d witness signatures, quorum %d", ErrHead, len(counted), st.Quorum)
	}
	return nil
}
