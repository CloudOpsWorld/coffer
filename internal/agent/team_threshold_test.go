package agent

import (
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/team/teamlog"
	"coffer/internal/vault"
)

// newKWorld: alice and bob (team admins) found the team; carol joins scope
// ops as a member and dave as a scope admin of ops (three admins), and the
// policy of ops' tier is raised to k (k > 1).
func newKWorld(t *testing.T, tier string, k int) *teamWorld {
	t.Helper()
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	w.admit("dave", nil)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "dave"})
	if k > 1 {
		w.govern("alice", "bob", map[string]string{"change": "policy-set", "scope": "ops", "tier": tier, "k": strconv.Itoa(k)})
	}
	return w
}

// request has who ask for item (1h, reason "deploy") and the admins sync.
func (w *teamWorld) request(who, item string, admins ...string) string {
	w.t.Helper()
	var rq map[string]string
	w.do(who, "team-request", map[string]string{"item": item, "duration": "1h", "reason": "deploy"}, nil, &rq)
	w.sync(admins...)
	return rq["request"]
}

// approveOut is team-approve's Data.
type approveOut struct {
	Grant     string `json:"grant"`
	Approvals int    `json:"approvals"`
	Need      int    `json:"need"`
}

// prompts is how many presence prompts name's agent has shown.
func (w *teamWorld) prompts(name string) int { return len(w.gates[name].prompted()) }

// requests is name's team-requests.
func (w *teamWorld) requests(name string) []RequestInfo {
	w.t.Helper()
	var l []RequestInfo
	w.do(name, "team-requests", nil, nil, &l)
	return l
}

// eventsLocked reads name's audit log while its agent writes none (s.mu
// held: every audit write takes it).
func (w *teamWorld) eventsLocked(name string) []audit.Event {
	w.t.Helper()
	e := w.env[name]
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	return e.events(w.t)
}

// session is name's team session.
func (w *teamWorld) session(name string) *teamSession {
	w.t.Helper()
	w.do(name, "team-status", nil, nil, nil) // loads it
	e := w.env[name]
	e.srv.mu.Lock()
	defer e.srv.mu.Unlock()
	return e.srv.team
}

// TestAgentApproveJoin: with k = 2 the first admin's approval is pending
// (1 of 2) and the member gets nothing; team-requests shows it to both
// admins (Mine for the first); the second admin's approval joins it, its
// prompt naming the first approver, and completes it (2 of 2). The answered
// request then leaves every admin's list, and a third admin's approve is
// refused before any prompt.
func TestAgentApproveJoin(t *testing.T) {
	w := newKWorld(t, "standard", 2)
	item := w.put("db", "hunter2")
	rid := w.request("carol", item, "alice", "bob", "dave")
	var a approveOut
	w.do("alice", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, &a)
	if a.Approvals != 1 || a.Need != 2 || a.Grant == "" {
		t.Fatalf("first approval %+v", a)
	}
	w.sync("carol")
	if _, err := w.cl["carol"].Team("team-get", map[string]string{"item": item}, nil, nil); !errors.Is(err, ErrNoGrant) {
		t.Fatalf("use with 1 of 2 approvals: %v", err)
	}
	for _, n := range []string{"alice", "bob"} {
		l := w.requests(n)
		if len(l) != 1 || l[0].ID != rid || l[0].Approvals != 1 || l[0].Need != 2 || !slices.Equal(l[0].Approvers, []string{"alice"}) ||
			l[0].Mine != (n == "alice") || l[0].Requester != "carol" {
			t.Fatalf("%s's requests %+v", n, l)
		}
	}
	before := w.prompts("bob")
	var b approveOut
	w.do("bob", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, &b)
	if b.Approvals != 2 || b.Need != 2 || b.Grant != a.Grant {
		t.Fatalf("second approval %+v (first %+v)", b, a)
	}
	ps := w.gates["bob"].prompted()
	if len(ps) != before+1 || !strings.Contains(ps[len(ps)-1], `joining the grant already approved by "alice" (2 of 2)`) {
		t.Fatalf("bob's prompt: %q", ps[len(ps)-1])
	}
	w.sync("carol")
	if sec := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(sec) != string(tcontent("hunter2")) {
		t.Fatalf("team-get: %q", sec)
	}
	var gs []GrantInfo
	w.do("carol", "team-grants", nil, nil, &gs)
	if len(gs) != 1 || !slices.Equal(gs[0].Approvers, []string{"alice", "bob"}) {
		t.Fatalf("carol's grants %+v", gs)
	}
	for _, n := range []string{"alice", "bob", "dave"} {
		if l := w.requests(n); len(l) != 0 {
			t.Fatalf("%s still lists the answered request: %+v", n, l)
		}
	}
	// dave's inbox dropped it: the approve finds no request (no prompt).
	before = w.prompts("dave")
	if _, err := w.cl["dave"].Team("team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approve of an answered request: %v", err)
	}
	if w.prompts("dave") != before {
		t.Fatal("an answered request prompted")
	}
}

// TestAgentApproveJoinConflict: terms that differ from the pending grant's
// are refused before the prompt; join=1 takes the pending grant's terms;
// an admin's second approval of its own pending grant, and an approval of
// a complete grant still in the inbox, are refused before the prompt.
func TestAgentApproveJoinConflict(t *testing.T) {
	w := newKWorld(t, "standard", 2)
	item := w.put("db", "hunter2")
	rid := w.request("carol", item, "alice", "bob", "dave")
	w.do("alice", "team-approve", map[string]string{"request": rid, "duration": "1h", "uses": "3"}, nil, nil)
	before := w.prompts("bob")
	for _, args := range []map[string]string{
		{"request": rid, "duration": "1h", "uses": "0"},
		{"request": rid, "duration": "1h"}, // the default terms: one use
		{"request": rid, "duration": "1h", "uses": "3", "edit": "1"},
		{"request": rid, "duration": "1h", "join": "1", "uses": "1"},
	} {
		_, err := w.cl["bob"].Team("team-approve", args, nil, nil)
		if !errors.Is(err, ErrBadRequest) || !strings.Contains(err.Error(), "uses=3, use only") {
			t.Fatalf("approve %v: %v", args, err)
		}
	}
	if w.prompts("bob") != before {
		t.Fatalf("a conflicting join prompted %d times", w.prompts("bob")-before)
	}
	// alice's own pending approval: refused before the prompt.
	before = w.prompts("alice")
	if _, err := w.cl["alice"].Team("team-approve", map[string]string{"request": rid, "duration": "1h", "join": "1"}, nil, nil); !errors.Is(err, ErrTeam) ||
		!strings.Contains(err.Error(), "approved already") {
		t.Fatalf("alice re-approves: %v", err)
	}
	if w.prompts("alice") != before {
		t.Fatal("re-approving one's own pending approval prompted")
	}
	// join=1 without terms takes the pending grant's.
	var b approveOut
	w.do("bob", "team-approve", map[string]string{"request": rid, "duration": "1h", "join": "1"}, nil, &b)
	if b.Approvals != 2 || b.Need != 2 {
		t.Fatalf("join %+v", b)
	}
	w.sync("carol")
	var gs []GrantInfo
	w.do("carol", "team-grants", nil, nil, &gs)
	if len(gs) != 1 || gs[0].Uses != 3 {
		t.Fatalf("carol's grant %+v", gs)
	}
	// dave still holds the request in its inbox until it lists; approving
	// it is refused before the prompt (the grant is complete).
	before = w.prompts("dave")
	if _, err := w.cl["dave"].Team("team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, nil); !errors.Is(err, ErrTeam) ||
		!strings.Contains(err.Error(), "granted already") {
		t.Fatalf("approve of a complete grant: %v", err)
	}
	if w.prompts("dave") != before {
		t.Fatal("approving a complete grant prompted")
	}
}

// TestAgentApproveJoinWithoutInbox: an admin whose inbox lacks the request
// (dropped here) sees it through the pending grant and joins it by id.
func TestAgentApproveJoinWithoutInbox(t *testing.T) {
	w := newKWorld(t, "standard", 2)
	item := w.put("db", "hunter2")
	rid := w.request("carol", item, "alice", "bob")
	w.do("alice", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, nil)
	ts := w.session("bob")
	for _, b := range ts.c.Inbox().Requests {
		ts.c.DropRequest(b)
	}
	l := w.requests("bob")
	if len(l) != 1 || l[0].ID != rid || l[0].Approvals != 1 || l[0].Requester != "carol" || l[0].Fingerprint == "" || l[0].Mine {
		t.Fatalf("bob's requests from the pending grant: %+v", l)
	}
	var b approveOut
	w.do("bob", "team-approve", map[string]string{"request": rid, "duration": "1h", "join": "1"}, nil, &b)
	if b.Approvals != 2 {
		t.Fatalf("join without inbox %+v", b)
	}
	w.sync("carol")
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
}

// TestAgentRequestsDropAnswered (trial walkthrough): with k = 1, once one
// admin approved a request, it leaves the other admin's team-requests
// instead of staying approvable, and no second grant can be made.
func TestAgentRequestsDropAnswered(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db", "hunter2")
	rid := w.request("carol", item, "alice", "bob")
	if l := w.requests("bob"); len(l) != 1 {
		t.Fatalf("bob's requests before: %+v", l)
	}
	var a approveOut
	w.do("alice", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, &a)
	if a.Approvals != 1 || a.Need != 1 {
		t.Fatalf("k=1 approval %+v", a)
	}
	if l := w.requests("bob"); len(l) != 0 {
		t.Fatalf("bob still lists the request alice answered: %+v", l)
	}
	if n := len(w.session("bob").c.Inbox().Requests); n != 0 {
		t.Fatalf("bob's inbox holds %d requests", n)
	}
	before := w.prompts("bob")
	if _, err := w.cl["bob"].Team("team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, nil); err == nil {
		t.Fatal("a second approval of an answered request")
	}
	if w.prompts("bob") != before {
		t.Fatal("approving an answered request prompted")
	}
}

// TestAgentApproveCheapRefusals: a missing reason the policy requires, and
// a duration over the tier's ceiling, are refused before the prompt.
func TestAgentApproveCheapRefusals(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	var out map[string]string
	w.do("alice", "team-put", map[string]string{"scope": "ops", "name": "root", "tier": "sensitive"}, tcontent("x"), &out)
	rid := w.request("carol", out["item"], "alice")
	before := w.prompts("alice")
	for args, want := range map[[2]string]string{
		{"1h", ""}:         "reason",
		{"200h", "deploy"}: "ceiling",
	} {
		a := map[string]string{"request": rid, "duration": args[0]}
		if args[1] != "" {
			a["reason"] = args[1]
		}
		if _, err := w.cl["alice"].Team("team-approve", a, nil, nil); !errors.Is(err, ErrBadRequest) || !strings.Contains(err.Error(), want) {
			t.Fatalf("approve %v: %v", a, err)
		}
	}
	if w.prompts("alice") != before {
		t.Fatal("a refused approval prompted")
	}
	w.do("alice", "team-approve", map[string]string{"request": rid, "duration": "1h", "reason": "on call"}, nil, nil)
}

// TestAgentPolicyPropose: team-propose policy-set returns the pending
// change described by client.Describe (current → proposed); after the
// co-signature team-policy and team-list show the new values. A change
// that changes nothing, a bad tier and an unknown scope are refused
// before the prompt.
func TestAgentPolicyPropose(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	var item map[string]string
	w.do("alice", "team-put", map[string]string{"scope": "ops", "name": "root", "tier": "sensitive"}, tcontent("x"), &item)
	before := w.prompts("alice")
	for _, args := range []map[string]string{
		{"change": "policy-set", "scope": "ops", "tier": "sensitive"},
		{"change": "policy-set", "scope": "ops", "tier": "top", "k": "2"},
		{"change": "policy-set", "scope": "ops", "tier": "sensitive", "ceiling": "90m30ms"},
		{"change": "policy-set", "scope": "nope", "tier": "sensitive", "ceiling": "24h"},
	} {
		if _, err := w.cl["alice"].Team("team-propose", args, nil, nil); !errors.Is(err, ErrBadRequest) && !errors.Is(err, ErrNotFound) {
			t.Fatalf("propose %v: %v", args, err)
		}
	}
	if w.prompts("alice") != before {
		t.Fatal("a refused policy proposal prompted")
	}
	var p PendingInfo
	w.do("alice", "team-propose", map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "ceiling": "24h"}, nil, &p)
	ts := w.session("alice")
	st := ts.c.State()
	want := ts.c.Describe(st, teamlog.Entry{Kind: teamlog.KindPolicySet, Body: teamlog.PolicySet{Scope: "ops", Tier: teamlog.TierSensitive,
		K: 1, Ceiling: 24 * 3600, ReasonRequired: true}.Marshal()})
	if p.Change != want || !strings.Contains(p.Change, "ceiling 7 days → 1 day") {
		t.Fatalf("pending change %q, want %q", p.Change, want)
	}
	if ps := w.gates["alice"].prompted(); !strings.Contains(ps[len(ps)-1], want) {
		t.Fatalf("prompt %q", ps[len(ps)-1])
	}
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	w.sync("alice")
	var pol []PolicyInfo
	w.do("alice", "team-policy", map[string]string{"scope": "ops"}, nil, &pol)
	if len(pol) != 2 || pol[1] != (PolicyInfo{Scope: "ops", Tier: "sensitive", K: 1, Ceiling: "24h0m0s", ReasonRequired: true, Admins: 2}) ||
		pol[0] != (PolicyInfo{Scope: "ops", Tier: "standard", K: 1, Ceiling: "until-revoked", Admins: 2}) {
		t.Fatalf("team-policy %+v", pol)
	}
	if _, err := w.cl["alice"].Team("team-policy", map[string]string{"scope": "nope"}, nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy of an unknown scope: %v", err)
	}
	var list []TeamItemInfo
	w.do("alice", "team-list", nil, nil, &list)
	if len(list) != 1 || list[0].K != 1 || list[0].CeilingS != 24*3600 || !list[0].ReasonRequired {
		t.Fatalf("team-list %+v", list)
	}
}

// TestAgentProposeRefusedBeforePrompt (final review I-3): a proposal the
// log's rules refuse is refused by the proposing agent before its
// presence prompt: no prompt, no "allow" propose record, nothing sent to
// the server (team-pending stays empty). Scope ops has 3 admins at
// sensitive k = 3 (stuck): lowering k, until-revoked or 30 s or 9 days on
// sensitive, k = N, any other change to the stuck tier, and a removal
// that would leave 2 < k admins.
func TestAgentProposeRefusedBeforePrompt(t *testing.T) {
	w := newKWorld(t, "sensitive", 2)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "carol"}) // N = 4
	w.govern("alice", "bob", map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "3"})
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-remove", "scope": "ops", "member": "carol"}) // N = 3 = k
	proposed := func() int {
		n := 0
		for _, e := range w.eventsLocked("alice") {
			if e.Kind == audit.KindTeamLog && e.Action == "propose" && e.Decision == "allow" {
				n++
			}
		}
		return n
	}
	before, records := w.prompts("alice"), proposed()
	for _, args := range []map[string]string{
		{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "2"},
		{"change": "policy-set", "scope": "ops", "tier": "sensitive", "ceiling": "until-revoked"},
		{"change": "policy-set", "scope": "ops", "tier": "sensitive", "ceiling": "30s"},
		{"change": "policy-set", "scope": "ops", "tier": "sensitive", "ceiling": "216h"},
		{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "4"},
		{"change": "policy-set", "scope": "ops", "tier": "sensitive", "ceiling": "24h"},
		{"change": "policy-set", "scope": "ops", "tier": "standard", "k": "3"},
		{"change": "scope-admin-remove", "scope": "ops", "member": "dave"},
	} {
		if _, err := w.cl["alice"].Team("team-propose", args, nil, nil); !errors.Is(err, ErrTeam) {
			t.Fatalf("propose %v: %v", args, err)
		}
	}
	if _, err := w.cl["alice"].Team("team-propose", map[string]string{"change": "policy-set", "scope": "ops", "tier": "sensitive", "k": "2"}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "lowering k from 3 to 2") {
		t.Fatalf("a weakening's refusal: %v", err)
	}
	if n := w.prompts("alice") - before; n != 0 {
		t.Fatalf("refused proposals prompted %d times", n)
	}
	if n := proposed() - records; n != 0 {
		t.Fatalf("%d allowed propose records for refused proposals", n)
	}
	var ps []PendingInfo
	w.do("bob", "team-pending", nil, nil, &ps)
	if len(ps) != 0 {
		t.Fatalf("refused proposals reached the server: %+v", ps)
	}
	// A change the rules accept still prompts once and is proposed.
	var p PendingInfo
	w.do("alice", "team-propose", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "carol"}, nil, &p)
	if w.prompts("alice")-before != 1 || proposed()-records != 1 {
		t.Fatalf("an accepted proposal: %d prompts, %d records", w.prompts("alice")-before, proposed()-records)
	}
}

// TestAgentStatusStuck: removing an admin leaves ops' standard tier
// stuck (2 admins, k = 2): team-status lists it, team-sync reports it,
// one team-sync audit event with Decision "stuck" is written for the
// change (not for every sync), and an approval is refused before the
// prompt. Restoring the admin is one more such event.
func TestAgentStatusStuck(t *testing.T) {
	w := newKWorld(t, "standard", 2)
	item := w.put("db", "hunter2")
	rid := w.request("carol", item, "alice")
	stuckEvents := func() int {
		n := 0
		for _, e := range w.eventsLocked("alice") {
			if e.Kind == audit.KindTeamSync && e.Decision == "stuck" {
				n++
			}
		}
		return n
	}
	if n := stuckEvents(); n != 0 {
		t.Fatalf("stuck events before: %d", n)
	}
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-remove", "scope": "ops", "member": "dave"})
	var sr map[string]any
	w.do("alice", "team-sync", nil, nil, &sr)
	w.sync("alice", "alice")
	const line = "scope ops, tier standard: 2 admins, needs 3 (k = 2); no new grants"
	if s, _ := sr["stuck"].([]any); len(s) != 1 || s[0] != line {
		t.Fatalf("sync's stuck %v", sr["stuck"])
	}
	var st TeamStatus
	w.do("alice", "team-status", nil, nil, &st)
	if !slices.Equal(st.Stuck, []string{line}) {
		t.Fatalf("status stuck %q", st.Stuck)
	}
	if n := stuckEvents(); n != 1 {
		t.Fatalf("stuck events after the change and 3 syncs: %d", n)
	}
	before := w.prompts("alice")
	if _, err := w.cl["alice"].Team("team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, nil); !errors.Is(err, ErrTeam) ||
		!strings.Contains(err.Error(), "tier stuck") {
		t.Fatalf("approve on a stuck tier: %v", err)
	}
	if w.prompts("alice") != before {
		t.Fatal("an approval on a stuck tier prompted")
	}
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "dave"})
	w.sync("alice")
	st = TeamStatus{}
	w.do("alice", "team-status", nil, nil, &st)
	if len(st.Stuck) != 0 || stuckEvents() != 2 {
		t.Fatalf("after restoring: stuck %q, %d events", st.Stuck, stuckEvents())
	}
}

// TestAgentRerequestShown: raising k drops a member's one-approval grant;
// its team-sync and team-status tell it to request access again.
func TestAgentRerequestShown(t *testing.T) {
	w := newKWorld(t, "standard", 1)
	item := w.put("db", "hunter2")
	gid := w.grant("carol", item, "1h", "0")
	var p PendingInfo
	w.do("alice", "team-propose", map[string]string{"change": "policy-set", "scope": "ops", "tier": "standard", "k": "2"}, nil, &p)
	w.do("bob", "team-cosign", map[string]string{"id": p.ID}, nil, nil)
	w.f.CoSign()
	// The k raise's change (printed by the CLI, listed by team pending)
	// says that existing versions keep their exposure until re-versioned.
	// The prompts' reasons carry the whole description, but the OS prompt
	// cuts a reason at hw.PromptReasonMax: the warning is not in the text
	// the person sees there, and the scope and tier are (§57).
	const keep = "older versions keep their exposure until edited (team edit)"
	pa, pb := w.gates["alice"].prompted(), w.gates["bob"].prompted()
	if !strings.Contains(p.Change, keep) || !strings.Contains(pa[len(pa)-1], keep) || !strings.Contains(pb[len(pb)-1], keep) {
		t.Fatalf("no re-version warning: change %q, prompts %q, %q", p.Change, pa[len(pa)-1], pb[len(pb)-1])
	}
	for _, r := range []string{pa[len(pa)-1], pb[len(pb)-1]} {
		shown := hw.ComposePrompt(hw.Prompt{Reason: r, Item: "team t"}, 256)
		if strings.Contains(shown, "exposure") || !strings.Contains(shown, `scope "ops"`) {
			t.Fatalf("the OS prompt text %q: want the scope, and no room for the warning", shown)
		}
	}
	var sr map[string]any
	w.do("carol", "team-sync", nil, nil, &sr)
	rr, _ := sr["rerequest"].([]any)
	if len(rr) != 1 || !strings.Contains(rr[0].(string), "grant "+gid[:16]) || !strings.Contains(rr[0].(string), "request access again") {
		t.Fatalf("sync's rerequest %v", sr["rerequest"])
	}
	var st TeamStatus
	w.do("carol", "team-status", nil, nil, &st)
	if len(st.Rerequest) != 1 || st.Rerequest[0] != rr[0] || st.Grants != 0 {
		t.Fatalf("status %+v", st)
	}
}

// reshareEvents is name's team-reshare events done (Decision allow).
func (w *teamWorld) reshareEvents(name string) []audit.Event {
	var out []audit.Event
	for _, e := range w.eventsLocked(name) {
		if e.Kind == audit.KindTeamReshare && e.Decision == "allow" {
			out = append(out, e)
		}
	}
	return out
}

// derived reports whether every name has derived its share of a new
// epoch (a team-reshare derive event).
func (w *teamWorld) derived(names ...string) bool {
	for _, n := range names {
		if !slices.ContainsFunc(w.reshareEvents(n), func(e audit.Event) bool { return e.Action == "derive" }) {
			return false
		}
	}
	return true
}

// keyHex is name's key id, as the re-share events name senders.
func (w *teamWorld) keyHex(name string) string {
	ts := w.session(name)
	id := ts.c.Keys().KeyID()
	return hex.EncodeToString(id[:8])
}

// TestAgentBackgroundReshare (P2-16): after an admin is added, the
// background loop's ticks of the three admins complete the new epoch
// with no prompt; each job is audited as team-reshare with its senders
// and sub-share hashes; the new admin can then approve (its share is of
// the new epoch).
func TestAgentBackgroundReshare(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db", "hunter2")
	w.admit("dave", nil)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "dave"})
	admins := []string{"alice", "bob", "dave"}
	prompts := map[string]int{}
	for _, n := range admins {
		prompts[n] = w.prompts(n)
		e, ts := w.env[n], w.session(n)
		go e.srv.teamLoop(ts, 20*time.Millisecond) // ends at the lock that ends the session
	}
	deadline := time.Now().Add(30 * time.Second)
	for !w.derived(admins...) {
		if time.Now().After(deadline) {
			t.Fatal("the background loop did not complete the epoch")
		}
		time.Sleep(20 * time.Millisecond)
	}
	var senders []string
	for _, n := range admins {
		if w.prompts(n) != prompts[n] {
			t.Fatalf("%s's re-share prompted", n)
		}
		for _, e := range w.reshareEvents(n) {
			if e.Action == "send" {
				senders = append(senders, n)
				if !strings.Contains(e.Method, "senders "+w.keyHex(n)) || !strings.Contains(e.Method, "sub-share sha256 ") || e.ItemID != item {
					t.Fatalf("%s's send event %+v", n, e)
				}
			}
		}
	}
	if len(senders) == 0 {
		t.Fatal("no send event")
	}
	for _, n := range admins {
		for _, e := range w.reshareEvents(n) {
			if e.Action == "derive" && (!strings.Contains(e.Method, "epoch 1") || !strings.Contains(e.Method, "senders "+w.keyHex(senders[0]))) {
				t.Fatalf("%s's derive event %+v", n, e)
			}
		}
	}
	// dave, who held no share of epoch 0, approves at epoch 1.
	rid := w.request("carol", item, "dave")
	w.do("dave", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, nil)
	w.sync("carol")
	if sec := w.do("carol", "team-get", map[string]string{"item": item}, nil, nil); string(sec) != string(tcontent("hunter2")) {
		t.Fatalf("team-get at epoch 1: %q", sec)
	}
}

// reshareNow runs the agents' re-share jobs (teamReshare, as the loop
// does after a sync) until none has anything left.
func (w *teamWorld) reshareNow(names ...string) {
	w.t.Helper()
	for range 8 {
		done := 0
		for _, n := range names {
			before := len(w.reshareEvents(n))
			w.env[n].srv.teamReshare(w.session(n))
			done += len(w.reshareEvents(n)) - before
		}
		if done == 0 {
			return
		}
	}
}

// TestAgentApproveAfterEpochChange: a pending approval of an epoch a
// re-share superseded is not joined: the next admin's approval starts the
// grant afresh at the new epoch (1 of 2, its prompt names no earlier
// approver), and a third admin completes it.
func TestAgentApproveAfterEpochChange(t *testing.T) {
	w := newKWorld(t, "standard", 2)
	item := w.put("db", "hunter2")
	rid := w.request("carol", item, "alice", "bob", "dave")
	w.do("alice", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, nil)
	w.admit("erin", nil)
	w.govern("alice", "bob", map[string]string{"change": "scope-admin-add", "scope": "ops", "member": "erin"})
	w.reshareNow("alice", "bob", "dave", "erin")
	if !w.derived("alice", "bob", "dave", "erin") {
		t.Fatal("the re-share did not complete")
	}
	var b approveOut
	w.do("bob", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, &b)
	ps := w.gates["bob"].prompted()
	if b.Approvals != 1 || b.Need != 2 || strings.Contains(ps[len(ps)-1], "joining") {
		t.Fatalf("approval after the epoch change %+v, prompt %q", b, ps[len(ps)-1])
	}
	var d approveOut
	w.do("dave", "team-approve", map[string]string{"request": rid, "duration": "1h"}, nil, &d)
	if d.Approvals != 2 {
		t.Fatalf("dave's join %+v", d)
	}
	w.sync("carol")
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
}

// TestLoadGrantOldFormatDropped (P2-1): a grant item of the plan-1 format
// (one signed approval in its approval field) does not stop the session
// loading: it is dropped, deleted from the vault at the next persist, and
// the member's valid grant still opens.
func TestLoadGrantOldFormatDropped(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db", "hunter2")
	w.grant("carol", item, "1h", "0")
	gs := w.internal("carol", vault.TypeTeamGrant)
	if len(gs) != 1 {
		t.Fatalf("carol's grant items: %d", len(gs))
	}
	e := w.env["carol"]
	e.srv.mu.Lock()
	g := e.srv.team.c.Cache().List()[0]
	// A plan-1 grant item: one signed approval, not a list (P2-1).
	err := putInternal(e.srv.v, nil, teamGrantPrefix+"0000", vault.TypeTeamGrant, map[string][]byte{
		"approval": b64(g.Approvals[0]), "envelopes": b64([]byte{0, 0, 0, 0}), "version": g.Version})
	// A plan-2 grant item: its approval body predates the group fields
	// (P3-2), 52 bytes shorter.
	if err == nil {
		err = putInternal(e.srv.v, nil, teamGrantPrefix+"0001", vault.TypeTeamGrant, map[string][]byte{
			"approval":  b64(encodeGrantList([][]byte{preGroupApproval(t, g.Approvals[0])})),
			"envelopes": b64(encodeGrantList(g.Envelopes)), "version": g.Version})
	}
	if err == nil {
		err = saveVault(e.srv.v)
	}
	e.srv.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if n := len(w.internal("carol", vault.TypeTeamGrant)); n != 3 {
		t.Fatalf("grant items with the old ones: %d", n)
	}
	if err := w.cl["carol"].Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.cl["carol"].Unlock(pass); err != nil {
		t.Fatal(err)
	}
	var l []GrantInfo
	w.do("carol", "team-grants", nil, nil, &l)
	if len(l) != 1 || l[0].ID != hex.EncodeToString(g.GrantID[:]) {
		t.Fatalf("grants after the reload %+v", l)
	}
	w.sync("carol") // persists: the old item goes
	if n := len(w.internal("carol", vault.TypeTeamGrant)); n != 1 {
		t.Fatalf("grant items after the persist: %d (an old one kept)", n)
	}
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
}

// TestAgentKOneEra: team-list reports each version's k when written
// (BornK) and marks a version written at k 1 in a tier now at k 2, not
// one written after the raise; team-status says "not checked" until an
// item list was fetched, then lists the k=1-era version only.
func TestAgentKOneEra(t *testing.T) {
	w := newKWorld(t, "standard", 1)
	old := w.put("db", "hunter2")
	w.govern("alice", "bob", map[string]string{"change": "policy-set", "scope": "ops", "tier": "standard", "k": "2"})
	w.sync("alice", "carol")
	fresh := w.put("api", "s3cret")
	var st TeamStatus
	w.do("carol", "team-status", nil, nil, &st)
	if st.ItemsChecked || len(st.KOneEra) != 0 {
		t.Fatalf("status before any list: %+v", st)
	}
	var list []TeamItemInfo
	w.do("carol", "team-list", nil, nil, &list)
	got := map[string]TeamItemInfo{}
	for _, it := range list {
		got[it.ID] = it
	}
	if got[old].BornK != 1 || got[old].K != 2 || got[fresh].BornK != 2 {
		t.Fatalf("team-list %+v", list)
	}
	if era, known := got[old].KOneEra(); !era || !known {
		t.Fatalf("old version not marked: %+v", got[old])
	}
	if era, known := got[fresh].KOneEra(); era || !known {
		t.Fatalf("a version born at k 2 marked: %+v", got[fresh])
	}
	st = TeamStatus{}
	w.do("carol", "team-status", nil, nil, &st)
	if !st.ItemsChecked || st.KOneEraUnknown != 0 || len(st.KOneEra) != 1 ||
		!strings.HasPrefix(st.KOneEra[0], "ops/(item "+old[:16]+") v1 (tier standard)") {
		t.Fatalf("status after a list: %+v", st)
	}
	// An absent BornK (an older server or agent) is unknown, never safe.
	if era, known := (TeamItemInfo{K: 2}).KOneEra(); era || known {
		t.Fatalf("absent born K: era %v known %v", era, known)
	}
}
