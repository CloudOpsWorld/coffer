package client

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"coffer/internal/team/identity"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
)

// Governance: every change after the genesis needs at least two admins'
// signatures (teamlog rules; a group add in a scope whose k is higher
// needs k, P3-20). One admin proposes it (Propose: the entry signed by it
// alone, kept by the server apart from the log for 7 days, R1); other
// admins list it (Pending), are shown it decoded, and co-sign it (CoSign),
// one at a time; the server appends it once teamlog.Apply accepts it, and
// until then keeps it pending with the signatures so far (PF3-1).

// PendingChange is a proposed log entry waiting for co-signatures.
type PendingChange struct {
	ID       [32]byte // teamlog.EntryHash
	Entry    teamlog.Entry
	Proposer [32]byte
	Signers  [][32]byte // who signed so far, sorted by key id, the proposer included
	// Need is the distinct signers the entry needs, from the verified
	// state (teamlog.SigsNeeded), never the server's word; 0 if the rules
	// refuse the entry on the verified state (CheckCoSign refuses it too).
	Need    int
	Created int64
	Expires int64
	Desc    string // what the change does, for the presence prompt
}

// Propose builds an entry of kind on the verified state with build (given
// the header binding it to this log position), signs it and posts it as
// pending. If the log moved meanwhile, the state is brought up to date and
// the entry rebuilt (bounded).
func (c *Client) Propose(ctx context.Context, kind teamlog.Kind, build func(h teamlog.Header) []byte) (PendingChange, error) {
	for attempt := 0; ; attempt++ {
		pc, err := c.proposeOnce(ctx, kind, build)
		if !errors.Is(err, ErrStale) || attempt >= maxRetries {
			return pc, err
		}
		if err := c.refresh(ctx); err != nil {
			return pc, err
		}
	}
}

func (c *Client) proposeOnce(ctx context.Context, kind teamlog.Kind, build func(h teamlog.Header) []byte) (PendingChange, error) {
	st := c.State()
	if st == nil {
		return PendingChange{}, ErrNoHead
	}
	me := c.cfg.Keys.KeyID()
	body := build(teamlog.Header{TeamID: st.TeamID, Seq: st.Seq, Prev: st.LastHash, Proposer: me})
	// A change only security keys could allow (the emergency stop, P6-1)
	// is refused here, before it is signed or sent: no client can make
	// one this version would accept.
	if err := teamlog.CheckProposal(st, kind, body); errors.Is(err, teamlog.ErrNeedsKeyCheck) {
		return PendingChange{}, fmt.Errorf("%w: %w", ErrRefused, err)
	}
	sig, err := c.cfg.Keys.Sign(kind.Domain(), body)
	if err != nil {
		return PendingChange{}, err
	}
	e := teamlog.Entry{Kind: kind, Body: body, Sigs: []wire.Signed{sig}}
	pc := PendingChange{ID: teamlog.EntryHash(kind, body), Entry: e, Proposer: me, Signers: [][32]byte{me}, Desc: c.Describe(st, e)}
	pc.Need, _ = teamlog.SigsNeeded(st, kind, body)
	err = c.do(ctx, func(s *session) error {
		b, err := s.call(proto.TypePropose, proto.Blob{Data: e.Marshal()}.Marshal())
		if err != nil {
			return err
		}
		h, err := proto.UnmarshalHash(b)
		if err != nil {
			return err
		}
		if h.H != pc.ID {
			return fmt.Errorf("%w: the server named the proposal by another id", ErrRefused)
		}
		return nil
	})
	return pc, err
}

// Pending lists the proposals waiting, each checked: an entry of a known
// kind, signed by its proposer and by at most teamlog.MaxSigs-1 others in
// key-id order, each a member of the verified state whose signature
// verifies. Entries that fail are left out.
func (c *Client) Pending(ctx context.Context) ([]PendingChange, error) {
	var pl proto.PendingList
	err := c.do(ctx, func(s *session) error {
		b, err := s.call(proto.TypePending, nil)
		if err != nil {
			return err
		}
		pl, err = proto.UnmarshalPendingList(b)
		return err
	})
	if err != nil {
		return nil, err
	}
	st := c.State()
	var out []PendingChange
	for _, p := range pl.Entries {
		pc, err := c.checkPending(st, p)
		if err == nil {
			out = append(out, pc)
		}
	}
	return out, nil
}

func (c *Client) checkPending(st *teamlog.State, p proto.Pending) (PendingChange, error) {
	if st == nil {
		return PendingChange{}, ErrNoHead
	}
	e, err := teamlog.UnmarshalEntry(p.Entry)
	if err != nil {
		return PendingChange{}, err
	}
	h, err := teamlog.BodyHeader(e.Body)
	if err != nil {
		return PendingChange{}, err
	}
	if e.Kind == teamlog.KindGenesis || !e.Kind.Known() || h.TeamID != st.TeamID || len(e.Sigs) == 0 || len(e.Sigs) > teamlog.MaxSigs {
		return PendingChange{}, fmt.Errorf("%w: malformed proposal", ErrRefused)
	}
	signers := make([][32]byte, 0, len(e.Sigs))
	for i, s := range e.Sigs {
		if i > 0 && bytes.Compare(e.Sigs[i-1].Signer[:], s.Signer[:]) >= 0 {
			return PendingChange{}, fmt.Errorf("%w: proposal signers not distinct and sorted", ErrRefused)
		}
		m, ok := st.Members[s.Signer]
		if !ok || s.Verify(m.Public.Sign) != nil {
			return PendingChange{}, fmt.Errorf("%w: proposal not signed by members", ErrRefused)
		}
		signers = append(signers, s.Signer)
	}
	if !slices.Contains(signers, h.Proposer) {
		return PendingChange{}, fmt.Errorf("%w: proposal not signed by its proposer", ErrRefused)
	}
	need, _ := teamlog.SigsNeeded(st, e.Kind, e.Body)
	return PendingChange{ID: teamlog.EntryHash(e.Kind, e.Body), Entry: e, Proposer: h.Proposer, Signers: signers, Need: need,
		Created: p.Created, Expires: p.Expires, Desc: c.Describe(st, e)}, nil
}

// CheckCoSign checks, without I/O, that this member may co-sign pc: it has
// not signed it already (the proposer included), the proposal has not
// expired by the wall clock, and the entry with this member's signature
// added is accepted by teamlog.Apply on the verified state, or refused for
// too few signers alone (a *teamlog.SigsError: it stays pending, PF3-1)
// while every other rule of the entry passes (teamlog.CheckProposal). So
// nobody signs what the rules refuse, or a change built on a log state it
// has not verified.
func (c *Client) CheckCoSign(pc PendingChange) error {
	_, err := c.checkCoSign(pc)
	return err
}

// checkCoSign is CheckCoSign; it also returns the signers the entry needs
// on the verified state.
func (c *Client) checkCoSign(pc PendingChange) (int, error) {
	me := c.cfg.Keys.KeyID()
	if pc.Proposer == me || slices.ContainsFunc(pc.Entry.Sigs, func(s wire.Signed) bool { return s.Signer == me }) {
		return 0, ErrSameAdmin
	}
	if pc.Expires != 0 && c.Now().Unix() >= pc.Expires {
		return 0, fmt.Errorf("%w: the proposal expired", ErrExpired)
	}
	st := c.State()
	if st == nil {
		return 0, ErrNoHead
	}
	h, err := teamlog.BodyHeader(pc.Entry.Body)
	if err != nil {
		return 0, err
	}
	if h.Seq != st.Seq || h.Prev != st.LastHash {
		return 0, ErrStale
	}
	// Apply checks the signer set (eligibility, count, the signatures), so
	// the trial carries this member's real signature (CPU only, not sent).
	sig, err := c.cfg.Keys.Sign(pc.Entry.Kind.Domain(), pc.Entry.Body)
	if err != nil {
		return 0, err
	}
	m := merged(pc.Entry, sig)
	_, err = teamlog.Apply(st, m)
	var se *teamlog.SigsError
	switch {
	case err == nil:
		return teamlog.SigsNeeded(st, pc.Entry.Kind, pc.Entry.Body)
	case !errors.As(err, &se) || se.Have != len(m.Sigs) || se.Have >= se.Need:
		return 0, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	// Short of signers only: the rest of the rules must pass as well.
	if err := teamlog.CheckProposal(st, pc.Entry.Kind, pc.Entry.Body); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrRefused, err)
	}
	return se.Need, nil
}

func merged(e teamlog.Entry, sig wire.Signed) teamlog.Entry {
	out := teamlog.Entry{Kind: e.Kind, Body: e.Body, Sigs: append(slices.Clone(e.Sigs), sig)}
	slices.SortFunc(out.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	return out
}

// CoSign adds this member's signature to a pending change (after
// CheckCoSign) and returns the server's answer: the log index it appended
// the entry at, or (Index 0) that the entry is still pending with Have of
// Need signatures. A pending answer whose Need is not the verified
// state's, or whose Have does not count this signature, is refused
// (ErrRefused); the signature has been sent by then. An appended entry is
// checked by the sync that brings it, like any other.
func (c *Client) CoSign(ctx context.Context, pc PendingChange) (proto.CoSignResult, error) {
	need, err := c.checkCoSign(pc)
	if err != nil {
		return proto.CoSignResult{}, err
	}
	sig, err := c.cfg.Keys.Sign(pc.Entry.Kind.Domain(), pc.Entry.Body)
	if err != nil {
		return proto.CoSignResult{}, err
	}
	var r proto.CoSignResult
	err = c.do(ctx, func(s *session) error {
		b, err := s.call(proto.TypeCoSignEntry, proto.CoSignEntry{ID: pc.ID, Sig: sig.Sig}.Marshal())
		if err != nil {
			return err
		}
		r, err = proto.UnmarshalCoSignResult(b)
		return err
	})
	if err != nil {
		return proto.CoSignResult{}, err
	}
	// Others may co-sign concurrently, so Have may be above ours.
	if r.Index == 0 && (int(r.Need) != need || int(r.Have) <= len(pc.Entry.Sigs)) {
		return r, fmt.Errorf("%w: the server says the change is pending with %d of %d signatures; the verified state needs %d "+
			"and it had %d before yours (your co-signature was sent)", ErrRefused, r.Have, r.Need, need, len(pc.Entry.Sigs))
	}
	return r, nil
}

// Describe says what an entry does, in the terms a presence prompt shows
// (names with fingerprints for people).
func (c *Client) Describe(st *teamlog.State, e teamlog.Entry) string {
	who := func(id [32]byte) string {
		if p, n, ok := c.Member(id); ok {
			return fmt.Sprintf("%q (%s)", n, identity.Fingerprint(c.cfg.TeamID, p))
		}
		if st != nil {
			if m, ok := st.Members[id]; ok {
				return fmt.Sprintf("%q (%s)", m.Name, identity.Fingerprint(c.cfg.TeamID, m.Public))
			}
		}
		return fmt.Sprintf("key %x", id[:8])
	}
	switch e.Kind {
	case teamlog.KindMemberAdd:
		var b teamlog.MemberAdd
		if b.Unmarshal(e.Body) == nil {
			return fmt.Sprintf("add member %q (%s) to scope %q", b.Name, identity.Fingerprint(c.cfg.TeamID, b.Member), b.Scope)
		}
	case teamlog.KindMemberRemove:
		var b teamlog.MemberRemove
		if b.Unmarshal(e.Body) == nil {
			if b.Scope == "" {
				return "remove " + who(b.Key) + " from the team"
			}
			return fmt.Sprintf("remove %s from scope %q", who(b.Key), b.Scope)
		}
	case teamlog.KindScopeAdminAdd, teamlog.KindScopeAdminRemove:
		var b teamlog.ScopeAdminChange
		if b.Unmarshal(e.Body) == nil {
			verb := "make %s an admin of scope %q"
			if e.Kind == teamlog.KindScopeAdminRemove {
				verb = "remove %s as an admin of scope %q"
			}
			return fmt.Sprintf(verb, who(b.Key), b.Scope)
		}
	case teamlog.KindTeamAdminAdd, teamlog.KindTeamAdminRemove:
		var b teamlog.TeamAdminChange
		if b.Unmarshal(e.Body) == nil {
			if e.Kind == teamlog.KindTeamAdminAdd {
				return "make " + who(b.Key) + " a team admin"
			}
			return "remove " + who(b.Key) + " as a team admin"
		}
	case teamlog.KindScopeCreate, teamlog.KindScopeDelete:
		var b teamlog.ScopeChange
		if b.Unmarshal(e.Body) == nil {
			if e.Kind == teamlog.KindScopeCreate {
				if keptPolicies(st, b.Scope) {
					return fmt.Sprintf("create scope %q (re-creates a deleted scope: its kept approval policies apply)", b.Scope)
				}
				return fmt.Sprintf("create scope %q", b.Scope)
			}
			return fmt.Sprintf("delete scope %q (its items stay on the server; its approval policies are kept and apply again if it is re-created)", b.Scope)
		}
	case teamlog.KindNodeSet:
		var b teamlog.NodeSet
		if b.Unmarshal(e.Body) == nil {
			return describeNodes(st, b.Nodes)
		}
	case teamlog.KindWitnessSet:
		var b teamlog.WitnessSet
		if b.Unmarshal(e.Body) == nil {
			return describeWitnesses(st, b.Witnesses, b.Quorum)
		}
	case teamlog.KindPolicySet:
		var b teamlog.PolicySet
		if b.Unmarshal(e.Body) == nil {
			return describePolicy(st, b)
		}
	case teamlog.KindGroupCreate:
		var b teamlog.GroupCreate
		if b.Unmarshal(e.Body) == nil {
			return fmt.Sprintf("create group %q in scope %q", b.Name, b.Scope)
		}
	case teamlog.KindGroupDelete:
		var b teamlog.GroupDelete
		if b.Unmarshal(e.Body) == nil {
			return fmt.Sprintf("delete group %s (its grants stop)", groupText(st, b.GroupID))
		}
	case teamlog.KindGroupMembers:
		var b teamlog.GroupMembers
		if b.Unmarshal(e.Body) == nil {
			var parts []string
			if len(b.Add) > 0 {
				parts = append(parts, "add "+c.nameList(st, b.Add))
			}
			if len(b.Remove) > 0 {
				parts = append(parts, "remove "+c.nameList(st, b.Remove))
			}
			if len(parts) == 0 {
				parts = []string{"no member added or removed"}
			}
			out := fmt.Sprintf("group %s: %s", groupText(st, b.GroupID), strings.Join(parts, "; "))
			if len(b.Remove) > 0 {
				out += " (re-keys the group)"
			}
			return out
		}
	case teamlog.KindEmergencyStop:
		return "emergency stop of the team (needs two team admins' security keys)"
	case teamlog.KindEmergencyResume:
		return "undo the team's emergency stop (needs two team admins' security keys)"
	}
	return fmt.Sprintf("a %s entry that does not decode", e.Kind)
}

// maxDescribeNames is the most names a Describe list shows (PF3-3): a
// 1024-key group entry must not flood a prompt or the audit.
const maxDescribeNames = 8

// groupText names a group in a description: scope/name on st, or its id.
func groupText(st *teamlog.State, id [16]byte) string {
	if st != nil {
		if g, ok := st.Group(id); ok {
			return g.Scope + "/" + g.Name
		}
	}
	return fmt.Sprintf("%x (not a group known here)", id[:])
}

// nameList is the quoted directory names of ids (a short key id for one
// not known here), sorted, at most maxDescribeNames, then "+N more".
func (c *Client) nameList(st *teamlog.State, ids [][32]byte) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		var m teamlog.Member
		known := false
		if st != nil {
			m, known = st.Members[id]
		}
		if _, n, ok := c.Member(id); ok {
			names = append(names, fmt.Sprintf("%q", n))
		} else if known {
			names = append(names, fmt.Sprintf("%q", m.Name))
		} else {
			names = append(names, fmt.Sprintf("key %x", id[:8]))
		}
	}
	slices.Sort(names)
	if len(names) <= maxDescribeNames {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:maxDescribeNames], ", ") + fmt.Sprintf(", +%d more", len(names)-maxDescribeNames)
}

// DescribeFields says what an entry does as fixed-label lines, the values
// a co-signer must check (fingerprints, scope, tier, k) each on a line of
// its own and ahead of any chosen text (names, quoted), so that no name
// can push them out of view or imitate one: team-preview shows them
// before the presence prompt. nil for an entry with nothing to add to
// Describe (node and witness sets, which name keys only).
func (c *Client) DescribeFields(st *teamlog.State, e teamlog.Entry) []string {
	who := func(role string, id [32]byte) []string {
		var p identity.Public
		var n string
		ok := false
		if p, n, ok = c.Member(id); !ok && st != nil {
			if m, in := st.Members[id]; in {
				p, n, ok = m.Public, m.Name, true
			}
		}
		if !ok {
			return []string{fmt.Sprintf("%s key id: %x (not a member known here)", role, id[:])}
		}
		return []string{fmt.Sprintf("%s fingerprint: %s", role, identity.Fingerprint(c.cfg.TeamID, p)), fmt.Sprintf("%s name: %q", role, n)}
	}
	scope := func(s string) string {
		if s == "" {
			return "scope: (the whole team)"
		}
		return fmt.Sprintf("scope: %q", s)
	}
	switch e.Kind {
	case teamlog.KindMemberAdd:
		var b teamlog.MemberAdd
		if b.Unmarshal(e.Body) == nil {
			return []string{"change: add a member", "member fingerprint: " + identity.Fingerprint(c.cfg.TeamID, b.Member), scope(b.Scope),
				fmt.Sprintf("member name: %q", b.Name)}
		}
	case teamlog.KindMemberRemove:
		var b teamlog.MemberRemove
		if b.Unmarshal(e.Body) == nil {
			return append([]string{"change: remove a member", scope(b.Scope)}, who("member", b.Key)...)
		}
	case teamlog.KindScopeAdminAdd, teamlog.KindScopeAdminRemove:
		var b teamlog.ScopeAdminChange
		if b.Unmarshal(e.Body) == nil {
			ch := "change: make a scope admin"
			if e.Kind == teamlog.KindScopeAdminRemove {
				ch = "change: remove a scope admin"
			}
			return append([]string{ch, scope(b.Scope)}, who("member", b.Key)...)
		}
	case teamlog.KindTeamAdminAdd, teamlog.KindTeamAdminRemove:
		var b teamlog.TeamAdminChange
		if b.Unmarshal(e.Body) == nil {
			ch := "change: make a team admin"
			if e.Kind == teamlog.KindTeamAdminRemove {
				ch = "change: remove a team admin"
			}
			return append([]string{ch}, who("member", b.Key)...)
		}
	case teamlog.KindScopeCreate, teamlog.KindScopeDelete:
		var b teamlog.ScopeChange
		if b.Unmarshal(e.Body) == nil {
			ch := "change: create a scope"
			if e.Kind == teamlog.KindScopeDelete {
				ch = "change: delete a scope"
			}
			return []string{ch, scope(b.Scope)}
		}
	case teamlog.KindPolicySet:
		var b teamlog.PolicySet
		if b.Unmarshal(e.Body) == nil {
			out := []string{"change: set an approval policy", "tier: " + tierText(b.Tier)}
			if st == nil {
				return append(out, fmt.Sprintf("k: %d (not checked: no verified state)", b.K), "ceiling: "+ceilingText(b.Ceiling),
					reasonText(b.ReasonRequired), scope(b.Scope))
			}
			cur := st.Policy(b.Scope, b.Tier)
			out = append(out, fmt.Sprintf("k: %d -> %d", cur.K, b.K), "ceiling: "+ceilingText(cur.Ceiling)+" -> "+ceilingText(b.Ceiling),
				"reason: "+reasonText(cur.ReasonRequired)+" -> "+reasonText(b.ReasonRequired))
			if b.K > cur.K {
				out = append(out, "note: older versions keep their exposure until edited (team edit)")
			}
			return append(out, scope(b.Scope))
		}
	case teamlog.KindGroupCreate:
		var b teamlog.GroupCreate
		if b.Unmarshal(e.Body) == nil {
			return []string{"change: create a group", scope(b.Scope), fmt.Sprintf("group id: %x", b.GroupID[:]), fmt.Sprintf("group name: %q", b.Name)}
		}
	case teamlog.KindGroupDelete:
		var b teamlog.GroupDelete
		if b.Unmarshal(e.Body) == nil {
			lines, name := groupFields(st, b.GroupID, scope)
			out := append([]string{"change: delete a group"}, lines...)
			if name != "" {
				out = append(out, name)
			}
			return append(out, "effect: every grant of the group stops at once")
		}
	case teamlog.KindGroupMembers:
		var b teamlog.GroupMembers
		if b.Unmarshal(e.Body) == nil {
			lines, name := groupFields(st, b.GroupID, scope)
			out := append([]string{"change: group membership"}, lines...)
			switch n, err := teamlog.SigsNeeded(st, e.Kind, e.Body); {
			case st == nil:
				out = append(out, "signatures needed: (not checked: no verified state)")
			case err != nil:
				out = append(out, "signatures needed: (none: the verified state refuses this change)")
			default:
				out = append(out, fmt.Sprintf("signatures needed: %d", n))
			}
			if len(b.Remove) > 0 {
				out = append(out, "effect: re-keys the group")
			}
			// Checked values (fingerprints) first, then the chosen text
			// (the group's and the members' names), in the same order.
			var names []string
			member := func(role string, id [32]byte) {
				p, n, ok := c.Member(id)
				if !ok && st != nil {
					if m, in := st.Members[id]; in {
						p, n, ok = m.Public, m.Name, true
					}
				}
				if !ok {
					out = append(out, fmt.Sprintf("%s member key id: %x (not a member known here)", role, id[:]))
					return
				}
				out = append(out, fmt.Sprintf("%s member fingerprint: %s", role, identity.Fingerprint(c.cfg.TeamID, p)))
				names = append(names, fmt.Sprintf("%s member name: %q", role, n))
			}
			for _, id := range b.Add {
				member("add", id)
			}
			for _, id := range b.Remove {
				member("remove", id)
			}
			if name != "" {
				out = append(out, name)
			}
			return append(out, names...)
		}
	}
	return nil
}

// groupFields is a group's checked lines on st (its scope and id, or its
// id marked unknown) and its quoted name line ("" when unknown).
func groupFields(st *teamlog.State, id [16]byte, scope func(string) string) (lines []string, name string) {
	if st != nil {
		if g, ok := st.Group(id); ok {
			return []string{scope(g.Scope), fmt.Sprintf("group id: %x", id[:])}, fmt.Sprintf("group name: %q", g.Name)
		}
	}
	return []string{fmt.Sprintf("group id: %x (not a group known here)", id[:])}, ""
}

// keptPolicies reports whether st holds policies of scope, which is not a
// scope now: a deleted scope's policies stay, and a re-created scope
// inherits them (teamlog, final review I-1).
func keptPolicies(st *teamlog.State, scope string) bool {
	if st == nil {
		return false
	}
	if _, ok := st.Scopes[scope]; ok {
		return false
	}
	for k := range st.Policies {
		if k.Scope == scope {
			return true
		}
	}
	return false
}

// describePolicy shows a policy change field by field, the effective
// policy on the verified state next to the proposed one (current →
// proposed), and marks each field that the change weakens. This version
// accepts only strengthening (P2-4), but the text does not rely on it: the
// co-signing admin sees what would change either way. A k raise also says
// that existing versions keep their exposure until they are re-versioned
// (shown in the CLI and team pending, not in the OS prompt: see below).
func describePolicy(st *teamlog.State, p teamlog.PolicySet) string {
	head := fmt.Sprintf("policy for scope %q, tier %s", p.Scope, tierText(p.Tier))
	if st == nil {
		return fmt.Sprintf("%s: k %d, ceiling %s, %s (NOT CHECKED: no verified state to compare with; sync first)",
			head, p.K, ceilingText(p.Ceiling), reasonText(p.ReasonRequired))
	}
	cur := st.Policy(p.Scope, p.Tier)
	weaker := func(w bool, what string) string {
		if w {
			return " (WEAKER: " + what + ")"
		}
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (current → proposed): k %d → %d%s", head, cur.K, p.K, weaker(p.K < cur.K, "fewer approving admins"))
	longer := cur.Ceiling != 0 && (p.Ceiling == 0 || p.Ceiling > cur.Ceiling)
	fmt.Fprintf(&b, ", ceiling %s → %s%s", ceilingText(cur.Ceiling), ceilingText(p.Ceiling), weaker(longer, "longer grants"))
	fmt.Fprintf(&b, ", %s → %s%s", reasonText(cur.ReasonRequired), reasonText(p.ReasonRequired),
		weaker(cur.ReasonRequired && !p.ReasonRequired, "no reason asked"))
	if _, ok := st.Scopes[p.Scope]; !ok {
		b.WriteString("; NO SUCH SCOPE")
	} else {
		fmt.Fprintf(&b, "; the scope has %d admins", len(st.ScopeAdmins(p.Scope)))
	}
	if p.K > cur.K {
		// Re-share moves shares but never changes a_v (Task 12 ruling,
		// amended by the final review): say so wherever this description
		// is shown in full: team cosign prints it before its prompt, team
		// policy set prints it after the proposal was sent, team pending
		// lists it, and the audit records it. The OS presence prompt does
		// not show it: it cuts the reason ("propose: " or "co-sign: "
		// and this description) at hw.PromptReasonMax (48) characters,
		// which keep the scope and tier, the part being approved.
		b.WriteString("; older versions keep their exposure until edited (team edit)")
	}
	return b.String()
}

func tierText(t uint8) string {
	switch t {
	case teamlog.TierStandard:
		return "standard"
	case teamlog.TierSensitive:
		return "sensitive"
	case teamlog.TierTop:
		return "top"
	}
	return fmt.Sprintf("%d (unknown)", t)
}

// ceilingText says a ceiling in seconds: 0 is until revoked.
func ceilingText(s uint64) string {
	unit := func(n uint64, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return fmt.Sprintf("%d %ss", n, name)
	}
	switch {
	case s == 0:
		return "until revoked"
	case s%86400 == 0:
		return unit(s/86400, "day")
	case s%3600 == 0:
		return unit(s/3600, "hour")
	case s%60 == 0:
		return unit(s/60, "minute")
	}
	return unit(s, "second")
}

func reasonText(required bool) string {
	if required {
		return "reason required"
	}
	return "no reason"
}

// KeyFingerprint names a server or witness key in prompts: its key id's
// first 16 bytes in groups of four hex digits.
func KeyFingerprint(k ed25519.PublicKey) string {
	id := wire.KeyID(k)
	h := hex.EncodeToString(id[:16])
	var parts []string
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, " ")
}

func roleName(r uint8) string {
	switch r {
	case teamlog.RoleFront:
		return "front"
	case teamlog.RoleShard:
		return "shard"
	case teamlog.RoleLog:
		return "log"
	}
	return fmt.Sprintf("role %d", r)
}

// describeWitnesses lists, against the verified state, every witness key
// that enters and leaves and the new quorum (R32).
func describeWitnesses(st *teamlog.State, next []ed25519.PublicKey, quorum uint8) string {
	if st == nil {
		return "replace the witness set (NOT CHECKED: no verified state to compare with; sync first)"
	}
	old := map[[32]byte]bool{}
	for _, k := range st.Witnesses {
		old[wire.KeyID(k)] = true
	}
	nw := map[[32]byte]bool{}
	var b strings.Builder
	fmt.Fprintf(&b, "replace the witness set: quorum %d of %d (was %d of %d)", quorum, len(next), st.Quorum, len(st.Witnesses))
	for _, k := range next {
		nw[wire.KeyID(k)] = true
		if !old[wire.KeyID(k)] {
			fmt.Fprintf(&b, "; ADD witness %s", KeyFingerprint(k))
		}
	}
	for _, k := range st.Witnesses {
		if !nw[wire.KeyID(k)] {
			fmt.Fprintf(&b, "; REMOVE witness %s", KeyFingerprint(k))
		}
	}
	return b.String()
}

// describeNodes lists, against the verified state, every server node that
// enters, leaves or changes role or address (R32).
func describeNodes(st *teamlog.State, next []teamlog.Node) string {
	if st == nil {
		return "replace the server node set (NOT CHECKED: no verified state to compare with; sync first)"
	}
	node := func(n teamlog.Node) string {
		return fmt.Sprintf("%s (%s at %q)", KeyFingerprint(n.Key), roleName(n.Role), n.Addr)
	}
	old := map[[32]byte]teamlog.Node{}
	for _, n := range st.Nodes {
		old[wire.KeyID(n.Key)] = n
	}
	nw := map[[32]byte]bool{}
	var b strings.Builder
	fmt.Fprintf(&b, "replace the server node set: %d nodes (was %d)", len(next), len(st.Nodes))
	for _, n := range next {
		id := wire.KeyID(n.Key)
		nw[id] = true
		switch o, ok := old[id]; {
		case !ok:
			fmt.Fprintf(&b, "; ADD node %s", node(n))
		case o.Role != n.Role || o.Addr != n.Addr:
			fmt.Fprintf(&b, "; CHANGE node %s to %s at %q", node(o), roleName(n.Role), n.Addr)
		}
	}
	for _, n := range st.Nodes {
		if !nw[wire.KeyID(n.Key)] {
			fmt.Fprintf(&b, "; REMOVE node %s", node(n))
		}
	}
	return b.String()
}

// ---- founding and joining (no Client yet) ----

// Endpoint is how to reach a team server before membership: its literal
// IP:port, its key, and a knock key.
type Endpoint struct {
	Addr  string
	Node  ed25519.PublicKey
	Knock []byte
	Dial  DialFunc // nil: Dial
}

func (ep Endpoint) call(ctx context.Context, signer crypto.Signer, reqs ...[2]any) ([]byte, error) {
	dial := ep.Dial
	if dial == nil {
		dial = Dial
	}
	ctx, cancel := context.WithTimeout(ctx, 2*RequestTimeout)
	defer cancel()
	conn, err := dial(ctx, ep.Addr, signer, ep.Node, ep.Knock)
	if err != nil {
		return nil, dialErr(context.Background(), err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	var last []byte
	for _, r := range reqs {
		if last, err = call(conn, fail, r[0].(uint16), r[1].([]byte)); err != nil {
			return nil, err
		}
	}
	return last, nil
}

// Bootstrap appends the genesis entry (signed by both founders) to a fresh
// server with its one-time bootstrap token.
func Bootstrap(ctx context.Context, ep Endpoint, signer crypto.Signer, token [32]byte, genesis teamlog.Entry) error {
	_, err := ep.call(ctx, signer,
		[2]any{proto.TypeBootstrap, proto.Bootstrap{Token: token}.Marshal()},
		[2]any{proto.TypeAppendLog, proto.AppendLog{Entry: genesis.Marshal()}.Marshal()})
	return err
}

// Join sends a newcomer's join request with an invite token; the team
// admins see it in their inbox and propose adding the newcomer.
// The request carries the newcomer's signature of its JoinClaim (this
// team, the token's hash, its identity and name), which binds it to this
// invite's approval.
func Join(ctx context.Context, ep Endpoint, id *identity.Identity, token [32]byte, name string) error {
	pub := id.Public().Marshal()
	claim := proto.JoinClaim{TeamID: id.TeamID, TokenHash: sha256.Sum256(token[:]), Public: pub, Name: name}.Marshal()
	sig := wire.Sign(id.Sign, proto.DomainJoin, claim)
	_, err := ep.call(ctx, id.Sign,
		[2]any{proto.TypeJoinRequest, proto.JoinRequest{Token: token, Public: pub, Name: name, Sig: sig.Sig}.Marshal()})
	return err
}
