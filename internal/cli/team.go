package cli

// coffer team: the user-facing layer over the agent's team ops (spec §6,
// §9, §17; internal/agent/team.go has each op's arguments).
//
// Every string the agent hands back that a person or the team server
// chose (team, member, item and scope names, reasons, change
// descriptions, errors, alarms) goes through clean() before printing.
// Codes that are secrets (founding code, founder's answer, invite code)
// go to a new owner-only file (--out) or to a terminal, never to a pipe.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"coffer/internal/agent"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/team/items"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
	"coffer/internal/vault"
)

// teamAgent is what the team commands need from the agent: an
// *agent.Client (tests substitute a fake).
type teamAgent interface {
	Team(op string, args map[string]string, secret []byte, out any) ([]byte, error)
	Show(nameOrID string) (agent.ItemMeta, error)
	RevealField(nameOrID, field string, lockPass []byte) ([]byte, agent.FieldInfo, error)
	Close() error
}

// teamDial returns a client to the agent (starting it if needed); tests
// replace it.
var teamDial = func(e *Env) (teamAgent, error) {
	c, err := connect(e)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// teamConnect returns a client to the agent that shows, before each team
// op with a presence prompt, what that prompt will confirm (shownAgent).
func teamConnect(e *Env) (teamAgent, error) {
	c, err := teamDial(e)
	if err != nil {
		return nil, err
	}
	return &shownAgent{teamAgent: c, e: e}, nil
}

// shownOps are the team ops whose presence prompt's reason can be longer
// than the OS prompt shows (hw.PromptReasonMax): before each, the agent's
// team-preview of the prompt is printed in full. The rest (put, get, copy)
// name what they confirm in the prompt's item and a reason that fits.
var shownOps = map[string]bool{
	"team-found-start": true, "team-found-join": true, "team-found-finish": true, "team-invite": true,
	"team-invite-cancel": true, "team-join": true, "team-reset": true, "team-admit": true, "team-propose": true,
	"team-cosign": true, "team-approve": true, "team-revoke": true, "team-alert-rules-set": true, "team-decoy-set": true,
}

// shownAgent runs each shownOps op in two steps: team-preview, whose
// answer (what the agent will confirm and sign, as the agent computes it)
// is printed to stderr, then the op with Args "shown" set to the
// preview's digest, so that the agent refuses before its prompt if what
// it would confirm is not what was printed. An agent that cannot preview
// (an older one) is not asked to run the op at all.
type shownAgent struct {
	teamAgent
	e *Env
}

func (c *shownAgent) Team(op string, args map[string]string, secret []byte, out any) ([]byte, error) {
	if !shownOps[op] {
		return c.teamAgent.Team(op, args, secret, out)
	}
	a := map[string]string{"op": op}
	for k, v := range args {
		if k != "op" && k != "shown" {
			a[k] = v
		}
	}
	var p agent.PromptPreview
	if _, err := c.teamAgent.Team("team-preview", a, secret, &p); err != nil {
		return nil, err // refused before its prompt, or an agent without team-preview
	}
	if p.Digest == "" {
		return nil, errors.New("not asking the agent to confirm: it did not show what its prompt would confirm " +
			"(an older agent? run `coffer agent stop`, then try again)")
	}
	printPreview(c.e, p)
	a = maps.Clone(args)
	if a == nil {
		a = map[string]string{}
	}
	a["shown"] = p.Digest
	b, err := c.teamAgent.Team(op, a, secret, out)
	if errors.Is(err, agent.ErrConflict) {
		err = fmt.Errorf("%w (what it would confirm is no longer what is printed above, or changed during the prompt; "+
			"nothing was confirmed: run the command again)", err)
	}
	return b, err
}

// printPreview prints what the next presence prompt confirms, in full.
func printPreview(e *Env, p agent.PromptPreview) {
	fmt.Fprintln(e.Stderr, "Confirm in the prompt that follows only if this is what you mean (the prompt shows the start of it):")
	fmt.Fprintf(e.Stderr, "  %s: %s\n", clean(p.Item), clean(p.Reason))
	for _, d := range p.Details {
		fmt.Fprintf(e.Stderr, "    %s\n", clean(d))
	}
}

type teamSub struct {
	name, args, help string
	run              func(e *Env, args []string) error
}

var teamSubs []teamSub

func init() {
	teamSubs = []teamSub{
		{"found start", "--bootstrap CODE|--bootstrap-file F --name TEAM --as YOU --witness KEY... --quorum N [--out FILE]",
			"first founder: start a team on a fresh server (CODE from `coffer-server init`; KEY: a witness public key " +
				"as `coffer-server witness init` prints it); prints the founding code for the second founder", teamFoundStart},
		{"found join", "FILE --as YOU [--out FILE]",
			"second founder: co-sign the team in the founding code read from FILE; prints the answer for the first founder", teamFoundJoin},
		{"found finish", "FILE [--resume]",
			"first founder: check the second founder's answer (FILE) and create the team; --resume finishes one interrupted after the genesis was pinned", teamFoundFinish},
		{"status", "", "show this vault's team membership, sync state, clock check and alarms", teamSimple("team-status", teamPrintStatus)},
		{"sync", "", "sync with the team server now", teamSimple("team-sync", teamPrintSync)},
		{"invite cancel", "ID|--code-file F", "cancel an invite (its code stops working)", teamInviteCancel},
		{"invite", "[--scope S] [--out FILE]",
			"make a one-time invite code, valid 7 days (a secret: written to a new file readable only by you, or shown on a terminal)", teamInvite},
		{"join", "CODE|--code-file F --name NAME [--timeout DUR] | --resume [--timeout DUR]",
			"ask to join with an invite code, print your fingerprint for the admins, and wait (default 10m) for the admission; --resume waits again", teamJoin},
		{"admit", "[JOINID --fingerprint F [--scope S]]",
			"list join requests; with JOINID, admit the newcomer after comparing the fingerprint they read out to you (two admins each do this)", teamAdmit},
		{"scope create", "NAME", "propose a new scope (a second admin co-signs)", teamPropose("scope-create", 1)},
		{"scope delete", "NAME", "propose deleting a scope (a second admin co-signs)", teamPropose("scope-delete", 1)},
		{"scope admin add", "SCOPE MEMBER", "propose MEMBER as an admin of SCOPE (a second admin co-signs)", teamPropose("scope-admin-add", 2)},
		{"scope admin remove", "SCOPE MEMBER", "propose removing MEMBER as an admin of SCOPE (a second admin co-signs)", teamPropose("scope-admin-remove", 2)},
		{"remove", "MEMBER [--scope S]", "propose removing a member (from the team, or from scope S; a second admin co-signs)", teamPropose("member-remove", 0)},
		{"admin add", "MEMBER", "propose MEMBER as a team admin (a second team admin co-signs)", teamPropose("team-admin-add", 0)},
		{"admin remove", "MEMBER", "propose removing MEMBER as a team admin (a second team admin co-signs)", teamPropose("team-admin-remove", 0)},
		{"policy set", "SCOPE TIER [--k N] [--ceiling DUR|--until-revoked] [--reason-required]",
			"propose a change of the approval policy of SCOPE's TIER (standard or sensitive): N admins must approve a grant, " +
				"at most DUR long; only strengthening (raise k, shorten the ceiling, add a reason) is possible in this version; " +
				"--until-revoked is for the standard tier only (a second admin co-signs)", teamPolicySet},
		{"policy", "[SCOPE]",
			"list the effective approval policies (approvals needed, grant ceiling, reason required, admins) of your scopes, " +
				"and the tiers stuck for want of admins", teamPolicy},
		{"group create", "SCOPE/NAME", "propose a new group of members of SCOPE, to ask for grants as one (a second admin co-signs)", teamGroupPropose("group-create")},
		{"group delete", "SCOPE/NAME", "propose deleting a group; its grants stop at once (a second admin co-signs)", teamGroupPropose("group-delete")},
		{"group add", "SCOPE/NAME MEMBER...",
			"propose adding members to a group; members must be in SCOPE; adding needs the signatures of max(2, the scope's highest k) admins of SCOPE, the proposer and as many co-signers as that needs",
			teamGroupPropose("group-add")},
		{"group remove", "SCOPE/NAME MEMBER...",
			"propose removing members from a group; removing re-keys the group in the background; members must be in SCOPE (a second admin co-signs)",
			teamGroupPropose("group-remove")},
		{"groups", "[SCOPE] [--keys]",
			"list the groups of your scopes: members, re-key count, the admins outside each, and with --keys whether its key is ready", teamGroups},
		{"pending", "", "list the proposed changes waiting for a second admin", teamSimple("team-pending", teamPrintPending)},
		{"cosign", "ID", "co-sign a proposed change (the change, a policy shown as current and proposed, is printed before the confirmation prompt, which shows only its start)", teamCosign},
		{"add", "SCOPE/NAME --tier standard|sensitive --from PERSONAL-ITEM",
			"share a copy of a personal item's fields as a new team item (each secret field of PERSONAL-ITEM is released once)", teamAdd},
		{"edit", "SCOPE/NAME --from PERSONAL-ITEM", "write a new version of a team item from a personal item's fields", teamEdit},
		{"list", "[SCOPE]", "list the team items in your scopes (no secrets); marks versions written while k was 1", teamList},
		{"requests", "", "list the access requests waiting for an admin, with the approvals a pending one has so far (\"approved 1/2 by NAME\")",
			teamSimple("team-requests", teamPrintRequests)},
		{"request", "SCOPE/NAME --for DUR [--group NAME] [--reason R]",
			"ask the scope's admins for access to an item (DUR like 8h or 2d; sensitive items: at most 7 days); --group NAME asks for the grant to go to your group SCOPE/NAME, for all its members", teamRequest},
		{"approve", "REQID --for DUR [--once|--unlimited] [--edit] [--reason R]",
			"grant a request: one use by default (--once); --unlimited allows any number of uses until it ends; --edit also allows new versions. " +
				"Where the policy needs several admins, each runs it: give no --once, --unlimited or --edit to join a grant another admin " +
				"started, on its terms (a flag that differs is refused); the grant is delivered once enough admins approved", teamApprove},
		{"deny", "REQID", "deny a request (the requester is not told)", teamDeny},
		{"revoke", "GRANTID", "revoke a grant (one you requested and still hold, or one on an item of a scope you administer)", teamOneArg("team-revoke", "grant", "Grant revoked.")},
		{"grants", "", "list the grants this vault holds", teamSimple("team-grants", teamPrintGrants)},
		{"alerts", "[--clear]",
			"list the alerts the team server raised to you as an admin, newest first; --clear removes the ones shown from this vault (the server's chain keeps every alert)",
			teamAlerts},
		{"alerts rules", "",
			"list the alert thresholds in force (team admins), marking defaults, and the changes waiting for a second team admin", teamAlertRules},
		{"alerts rules set", "RULE [--n N] [--window DUR] [--share P] [--part P]",
			"tighten an alert rule's thresholds (request-burst, off-hours, late-use, after-denial, refused-connections): " +
				"a lower N, a longer window, a share or part in the stricter direction; loosening needs security keys and is not possible " +
				"in this version; a second team admin runs the same command", teamAlertRulesSet},
		{"decoy mark", "SCOPE/NAME",
			"mark a team item of a scope you administer as a decoy: hidden from members' lists, and any request, approval, " +
				"use or fetch of it by a non-admin alerts the scope's admins (the member is not told); " +
				"a second admin of SCOPE runs the same command", teamDecoySet(true)},
		{"decoy unmark", "SCOPE/NAME",
			"unmark a decoy (the scope's admins and the team admins are alerted); a second admin of SCOPE runs the same command", teamDecoySet(false)},
		{"decoys", "[SCOPE]", "list the decoys of the scopes you administer, and the changes waiting for a second admin", teamDecoys},
		{"rotate-list", "[SCOPE] [--all|--released]",
			"list the item versions to re-version (`coffer team edit`) because a member, an admin or a group member who could open them " +
				"was removed; --all also lists those re-versioned since; --released lists instead every version released in the last 90 days " +
				"(admins of SCOPE; team admins: every scope)", teamRotateList},
		{"report verify", "FILE",
			"check a signed report offline against the team log this vault verified (its signer, its head's signatures, " +
				"every record's inclusion proof) and print its records, one a line", teamReportVerify},
		{"report", "(--item SCOPE/NAME | --member MEMBER | --scope SCOPE) [--since DUR] --out FILE",
			"write a signed report of the team server's records about an item, a member or a scope that you may read " +
				"(admins), as of the newest co-signed head, to a new file readable only by you; --since DUR: only the last DUR", teamReport},
		{"emergency-stop", "",
			"stop the team in an emergency: needs two team admins' security keys, which this version does not support (refused)", teamEmergencyStop},
		{"get", "SCOPE/NAME [FIELD] [--force|--reveal]",
			"write a field (default: the main one) of a team item you hold a grant for to stdout: --force to a pipe or file, --reveal to a terminal", teamGet},
		{"copy", "SCOPE/NAME [FIELD] [--no-clear]", "copy a field of a team item to the clipboard (cleared after 30 s)", teamCopy},
		{"reset", "[--abandon]",
			"delete this vault's unfinished team identity (founding or join not completed); --abandon also deletes an active " +
				"one, or a join whose admission cannot be checked (cannot be undone: rejoining needs a new invite)", teamReset},
	}
}

func teamUsageText() string {
	var b strings.Builder
	b.WriteString("usage: coffer team <sub-command> [arguments]\n\nsub-commands:\n")
	for _, s := range teamSubs {
		fmt.Fprintf(&b, "  coffer team %s %s\n      %s\n", s.name, s.args, s.help)
	}
	b.WriteString("\nMEMBER is a member's name or key id; SCOPE/NAME a team item (or its id from `coffer team list`).\n")
	return b.String()
}

func cmdTeam(e *Env, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(e.Stderr, teamUsageText())
		return usagef("a sub-command is required")
	}
	switch args[0] {
	case "help", "-h", "--help", "-help":
		fmt.Fprint(e.Stdout, teamUsageText())
		return nil
	}
	best, words := -1, 0
	for i, s := range teamSubs {
		w := strings.Fields(s.name)
		if len(w) > len(args) || len(w) <= words {
			continue
		}
		match := true
		for j := range w {
			if args[j] != w[j] {
				match = false
				break
			}
		}
		if match {
			best, words = i, len(w)
		}
	}
	if best < 0 {
		fmt.Fprint(e.Stderr, teamUsageText())
		return usagef("unknown sub-command %q", args[0])
	}
	return teamSubs[best].run(e, args[words:])
}

// teamFlags is the FlagSet of sub-command name; its --help shows the
// sub-command's line of the table, then the flags.
func teamFlags(e *Env, name string) *flag.FlagSet {
	fs := flags(e, "team "+name)
	fs.Usage = func() {
		for _, s := range teamSubs {
			if s.name == name {
				fmt.Fprintf(e.Stderr, "usage: coffer team %s %s\n    %s\n", s.name, s.args, s.help)
			}
		}
		fs.PrintDefaults()
	}
	return fs
}

// teamUsage is the usage error of sub-command name.
func teamUsage(name string) error {
	for _, s := range teamSubs {
		if s.name == name {
			return usagef("usage: coffer team %s %s", s.name, s.args)
		}
	}
	return usagef("usage: coffer team %s", name)
}

// teamDo connects, runs op and closes.
func teamDo(e *Env, op string, args map[string]string, secret []byte, out any) ([]byte, error) {
	c, err := teamConnect(e)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.Team(op, args, secret, out)
}

func teamSimple(op string, print func(e *Env, c teamAgent) error) func(*Env, []string) error {
	return func(e *Env, args []string) error {
		name := strings.TrimPrefix(op, "team-")
		pos, err := parse(teamFlags(e, name), args)
		if err != nil {
			return err
		}
		if len(pos) > 0 {
			return teamUsage(name)
		}
		c, err := teamConnect(e)
		if err != nil {
			return err
		}
		defer c.Close()
		return print(e, c)
	}
}

func teamOneArg(op, arg, done string) func(*Env, []string) error {
	return func(e *Env, args []string) error {
		name := strings.TrimPrefix(op, "team-")
		pos, err := parse(teamFlags(e, name), args)
		if err != nil {
			return err
		}
		if len(pos) != 1 || pos[0] == "" {
			return teamUsage(name)
		}
		if _, err := teamDo(e, op, map[string]string{arg: pos[0]}, nil, nil); err != nil {
			return err
		}
		fmt.Fprintln(e.Stdout, done)
		return nil
	}
}

// teamDeny denies a request: the agent drops it and tells the server
// (P6-11); when the server could not be told, the output says so (F15).
func teamDeny(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "deny"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] == "" {
		return teamUsage("deny")
	}
	var info agent.DenyInfo
	if _, err := teamDo(e, "team-deny", map[string]string{"request": pos[0]}, nil, &info); err != nil {
		return err
	}
	if info.Server == "not told" {
		fmt.Fprintln(e.Stdout, "Request denied (the server was not told: offline)")
		return nil
	}
	fmt.Fprintln(e.Stdout, "Request denied.")
	return nil
}

// ---- durations and tiers ----

// teamDuration parses a grant duration: a Go duration (8h, 90m) or a
// whole number of days (2d). It must be positive.
func teamDuration(s string) (time.Duration, error) {
	bad := usagef("--for wants a positive duration like 8h, 90m or 2d, got %q", s)
	if n, ok := strings.CutSuffix(s, "d"); ok {
		d, err := strconv.ParseUint(n, 10, 32)
		if err != nil || d == 0 || d > math.MaxInt64/uint64(24*time.Hour) {
			return 0, bad
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, bad
	}
	return d, nil
}

// teamCeiling is the grant ceiling of an item's scope and tier (spec
// §6.5; 0: until revoked). The agent reports the effective one
// (CeilingS, from the team's policy); only a tier this build does not
// know, which has none reported, gets the strictest (1 day).
func teamCeiling(it agent.TeamItemInfo) time.Duration {
	if it.CeilingS > 0 {
		return time.Duration(it.CeilingS) * time.Second
	}
	switch it.Tier {
	case "standard", "sensitive":
		return 0
	default:
		return 24 * time.Hour
	}
}

func ceilingText(d time.Duration) string {
	if d == 24*time.Hour {
		return "1 day"
	}
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return d.String()
}

// checkCeiling refuses d above the ceiling of the item it's for (the
// agent and the server refuse it too; this says so before anything is
// sent).
func checkCeiling(ref string, it agent.TeamItemInfo, d time.Duration) error {
	if c := teamCeiling(it); c > 0 && d > c {
		return fmt.Errorf("--for %s is above the ceiling of %s the team's policy sets for the %s tier, for %s",
			d, ceilingText(c), clean(it.Tier), clean(ref))
	}
	return nil
}

// ---- items ----

// isItemID reports whether s is a team item id (32 hex digits).
func isItemID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 16
}

// splitRef splits SCOPE/NAME.
func splitRef(ref string) (scope, name string, ok bool) {
	scope, name, ok = strings.Cut(ref, "/")
	return scope, name, ok && scope != "" && name != ""
}

// validGroupName reports whether name may name a group on the command
// line (`team group ...` and `team request --group`): not empty and
// without a "/" (SCOPE/NAME splits at the first one).
func validGroupName(name string) bool {
	return name != "" && !strings.Contains(name, "/")
}

// validRef reports whether ref is SCOPE/NAME or an item id.
func validRef(ref string) bool {
	_, _, ok := splitRef(ref)
	return ok || isItemID(ref)
}

// resolveItem finds the team item ref (SCOPE/NAME, or its id) in team-list.
// An id not listed is returned as is (found false), for the agent to judge.
func resolveItem(c teamAgent, ref string) (agent.TeamItemInfo, bool, error) {
	var l []agent.TeamItemInfo
	if _, err := c.Team("team-list", nil, nil, &l); err != nil {
		return agent.TeamItemInfo{}, false, err
	}
	if isItemID(ref) {
		for _, it := range l {
			if strings.EqualFold(it.ID, ref) {
				return it, true, nil
			}
		}
		return agent.TeamItemInfo{ID: strings.ToLower(ref)}, false, nil
	}
	scope, name, _ := splitRef(ref)
	var found []agent.TeamItemInfo
	for _, it := range l {
		if it.Scope == scope && it.Name == name {
			found = append(found, it)
		}
	}
	switch len(found) {
	case 1:
		return found[0], true, nil
	case 0:
		return agent.TeamItemInfo{}, false, fmt.Errorf("no team item %s in your scopes (names are known once an item "+
			"was written or opened on this device; `coffer team list` shows the ids)", clean(ref))
	}
	return agent.TeamItemInfo{}, false, fmt.Errorf("%d team items are called %s: use the id from `coffer team list`", len(found), clean(ref))
}

// ---- team item content (items.EncodeContent) ----

// contentFromPersonal reads every field of the personal item name: plain
// non-file values from its metadata, the others released one by one
// (each prompted and audited as a reveal), the main field first. The
// caller wipes the result.
func contentFromPersonal(e *Env, c teamAgent, name string) ([]byte, error) {
	m, err := c.Show(name)
	if err != nil {
		return nil, fmt.Errorf("personal item %q: %w", clean(name), err)
	}
	main := mainFieldOf(m)
	order := make([]agent.FieldMeta, 0, len(m.Fields))
	for _, f := range m.Fields {
		if f.Name == main {
			order = append([]agent.FieldMeta{f}, order...)
		} else {
			order = append(order, f)
		}
	}
	if len(order) == 0 {
		return nil, fmt.Errorf("personal item %q has no fields", clean(name))
	}
	var fs []items.Field
	defer func() {
		for _, f := range fs {
			secmem.Wipe(f.Value)
		}
	}()
	for _, f := range order {
		plain := f.Level == string(vault.LevelPlain)
		if plain && f.Kind != string(vault.KindFile) {
			fs = append(fs, items.Field{Name: f.Name, Value: []byte(f.Value)})
			continue
		}
		lock, err := lockFor(e, m, f, true)
		if err != nil {
			return nil, err
		}
		v, _, err := c.RevealField(m.ID, f.Name, lock)
		secmem.Wipe(lock)
		if err != nil {
			return nil, fmt.Errorf("personal item %q, field %q: %w", clean(name), clean(f.Name), err)
		}
		fs = append(fs, items.Field{Name: f.Name, Secret: !plain, Value: v})
	}
	b, err := items.EncodeContent(fs)
	if err != nil {
		return nil, fmt.Errorf("personal item %q cannot be shared as a team item: %w", clean(name), err)
	}
	return b, nil
}

// pickField returns field name of fs ("": the first, the main one).
func pickField(fs []items.Field, name string) (items.Field, error) {
	if len(fs) == 0 {
		return items.Field{}, items.ErrContent
	}
	if name == "" {
		return fs[0], nil
	}
	for _, f := range fs {
		if f.Name == name {
			return f, nil
		}
	}
	names := make([]string, len(fs))
	for i, f := range fs {
		names[i] = f.Name
	}
	return items.Field{}, fmt.Errorf("the team item has no field %q (its fields: %s)", clean(name), clean(strings.Join(names, ", ")))
}

// ---- secret codes ----

// maxTeamCode bounds a code file (an invite code is base32 of at most
// 32 KiB).
const maxTeamCode = 128 << 10

// readTeamCode reads a code from path ("-": stdin); the caller wipes it.
func readTeamCode(e *Env, path string) ([]byte, error) {
	var r io.Reader = e.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if err := store.CheckPrivate(f); err != nil {
			fmt.Fprintf(e.Stderr, "warning: the code file should be readable only by you: %v\n", err)
		}
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxTeamCode+1))
	if err != nil {
		secmem.Wipe(b)
		return nil, err
	}
	if len(b) > maxTeamCode {
		secmem.Wipe(b)
		return nil, fmt.Errorf("%s is too large to be a code", path)
	}
	return b, nil
}

// codeOut is where a secret code goes: a new owner-only file, or (f nil)
// the terminal.
type codeOut struct {
	path string
	f    *os.File
}

// openCodeOut checks where the code what will go before anything is asked
// of the agent: --out creates the new file now (exclusively, owner-only:
// mode 0600, on Windows a protected owner-only DACL; store.CreatePrivate),
// so an existing file is refused before an invite or identity is made;
// without --out stdout must be a terminal (a log, pipe or file would keep
// the secret).
func openCodeOut(e *Env, path, what string) (*codeOut, error) {
	if path == "" {
		if !e.StdoutTTY() {
			return nil, fmt.Errorf("refusing to write the %s to standard output, which is not a terminal (a log, pipe "+
				"or file would keep it): run this in a terminal, or use --out FILE (a new file, readable only by you)", what)
		}
		return &codeOut{}, nil
	}
	f, err := store.CreatePrivate(path)
	if err != nil {
		if _, serr := os.Lstat(path); serr == nil {
			return nil, fmt.Errorf("%s exists: refusing to overwrite it (give a new file)", path)
		}
		return nil, fmt.Errorf("cannot create %s: %w", path, err)
	}
	return &codeOut{path: path, f: f}, nil
}

// abort removes the file openCodeOut created (the code never came).
func (o *codeOut) abort() {
	if o.f != nil {
		o.f.Close()
		os.Remove(o.path)
	}
}

// write writes code (and wipes it): to the file, or indented on the
// terminal. The bytes go straight to the writer, not through fmt.
func (o *codeOut) write(e *Env, code []byte, what, undo string) error {
	defer secmem.Wipe(code)
	if o.f == nil {
		io.WriteString(e.Stdout, "\n")
		e.Stdout.Write(code)
		io.WriteString(e.Stdout, "\n\n")
		return nil
	}
	_, err := o.f.Write(code)
	if err == nil {
		_, err = o.f.Write([]byte{'\n'})
	}
	if err == nil {
		err = o.f.Sync()
	}
	if cerr := o.f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(o.path)
		return fmt.Errorf("cannot write the %s to %s: %w (%s)", what, o.path, err, undo)
	}
	fmt.Fprintf(e.Stdout, "The %s is in %s (readable only by you). It is a secret: hand it over privately, then delete the file.\n", what, o.path)
	return nil
}

// argvCodeWarning is printed when a secret code is given on the command
// line.
const argvCodeWarning = "warning: a code on the command line can be seen by other processes and is kept in your shell " +
	"history; prefer %s FILE (- for standard input)\n"

// ---- founding ----

const bootstrapPrefix = "coffer-bootstrap-1:"

// parseBootstrapCode decodes `coffer-server init`'s bootstrap code, as
// ParseBootstrapCode in cmd/coffer-server (a main package, which cannot be
// imported): address, node key, bootstrap knock key and token. The caller
// wipes knock and token.
func parseBootstrapCode(code []byte) (addr string, node ed25519.PublicKey, knock []byte, token [32]byte, err error) {
	bad := errors.New("not a bootstrap code (copy the whole code `coffer-server init` printed)")
	rest, ok := bytes.CutPrefix(bytes.TrimSpace(code), []byte(bootstrapPrefix))
	if !ok {
		return "", nil, nil, token, bad
	}
	b := make([]byte, base64.RawURLEncoding.DecodedLen(len(rest)))
	defer secmem.Wipe(b)
	n, err := base64.RawURLEncoding.Decode(b, rest)
	if err != nil {
		return "", nil, nil, token, bad
	}
	d := wire.NewDec(b[:n], 512)
	addr = d.String(64)
	node = bytes.Clone(d.Fixed(ed25519.PublicKeySize))
	knock = bytes.Clone(d.Bytes(64))
	copy(token[:], d.Fixed(32))
	if d.Done() != nil || len(knock) == 0 {
		secmem.Wipe(knock)
		secmem.Wipe(token[:])
		return "", nil, nil, token, bad
	}
	if _, err := netip.ParseAddrPort(addr); err != nil {
		secmem.Wipe(knock)
		secmem.Wipe(token[:])
		return "", nil, nil, token, errors.New("the bootstrap code's server address is not a literal IP:port")
	}
	return addr, node, knock, token, nil
}

// witnessKey parses a witness public key: hex (as `coffer-server witness
// init` prints it) or base64; it answers the agent's base64 form.
func witnessKey(s string) (string, error) {
	k, err := hex.DecodeString(s)
	if err != nil {
		k, err = base64.StdEncoding.DecodeString(s)
	}
	if err != nil || len(k) != ed25519.PublicKeySize {
		return "", usagef("--witness wants a witness public key (64 hex digits, as `coffer-server witness init` prints it), got %q", s)
	}
	return base64.StdEncoding.EncodeToString(k), nil
}

func teamFoundStart(e *Env, args []string) error {
	fs := teamFlags(e, "found start")
	boot := fs.String("bootstrap", "", "the bootstrap `code` coffer-server init printed")
	bootFile := fs.String("bootstrap-file", "", "read the bootstrap code from this `file` (- for stdin)")
	team := fs.String("name", "", "the team's `name`")
	as := fs.String("as", "", "your `name` in the team")
	var wits multi
	fs.Var(&wits, "witness", "a witness public `key` (repeatable)")
	quorum := fs.Int("quorum", 0, "how many witnesses must co-sign each head (`N`, 1 to the number of witnesses)")
	out := fs.String("out", "", "write the founding code to this new `file` instead of the terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || (*boot == "") == (*bootFile == "") || *team == "" || *as == "" {
		return teamUsage("found start")
	}
	var keys []string
	for _, w := range wits {
		k, err := witnessKey(w)
		if err != nil {
			return err
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return usagef("at least one --witness is required (a team cannot be created without one)")
	}
	if *quorum < 1 || *quorum > len(keys) {
		return usagef("--quorum is required: 1 to the number of witnesses (%d)", len(keys))
	}
	var code []byte
	if *bootFile != "" {
		if code, err = readTeamCode(e, *bootFile); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(e.Stderr, argvCodeWarning, "--bootstrap-file")
		code = []byte(*boot)
	}
	defer secmem.Wipe(code)
	addr, node, knock, token, err := parseBootstrapCode(code)
	if err != nil {
		return err
	}
	defer func() { secmem.Wipe(knock); secmem.Wipe(token[:]) }()
	secret := agent.EncodeParts([]agent.Part{{Name: "token", Value: token[:]}, {Name: "knock", Value: knock}})
	defer secmem.Wipe(secret)
	o, err := openCodeOut(e, *out, "founding code")
	if err != nil {
		return err
	}
	var mine struct {
		Fingerprint string `json:"fingerprint"`
	}
	fc, err := teamDo(e, "team-found-start", map[string]string{"team": *team, "name": *as, "server": addr,
		"node": base64.StdEncoding.EncodeToString(node), "witnesses": strings.Join(keys, ","), "quorum": strconv.Itoa(*quorum)}, secret, &mine)
	if err != nil {
		o.abort()
		return err
	}
	if err := o.write(e, fc, "founding code", "this vault now holds an unfinished team identity: remove it with `coffer team reset`"); err != nil {
		return err
	}
	printOwnFingerprint(e, mine.Fingerprint, "the second founder")
	fmt.Fprintln(e.Stdout, "Give the founding code to the second founder privately. They run `coffer team found join FILE --as NAME`,")
	fmt.Fprintln(e.Stdout, "and you then run `coffer team found finish ANSWER-FILE` with the answer they give back.")
	return nil
}

func teamFoundJoin(e *Env, args []string) error {
	fs := teamFlags(e, "found join")
	as := fs.String("as", "", "your `name` in the team")
	out := fs.String("out", "", "write the answer to this new `file` instead of the terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *as == "" {
		return teamUsage("found join")
	}
	code, err := readTeamCode(e, pos[0])
	if err != nil {
		return err
	}
	defer secmem.Wipe(code)
	o, err := openCodeOut(e, *out, "founder's answer")
	if err != nil {
		return err
	}
	var mine struct {
		Fingerprint string `json:"fingerprint"`
	}
	ans, err := teamDo(e, "team-found-join", map[string]string{"name": *as}, code, &mine)
	if err != nil {
		o.abort()
		return err
	}
	if err := o.write(e, ans, "founder's answer", "this vault now holds an unfinished team identity: remove it with `coffer team reset`"); err != nil {
		return err
	}
	printOwnFingerprint(e, mine.Fingerprint, "the first founder")
	fmt.Fprintln(e.Stdout, "Give the answer to the first founder privately; they run `coffer team found finish FILE`.")
	return nil
}

// printOwnFingerprint prints this founder's new identity fingerprint, for
// the other founder to compare with the one their prompt confirms.
func printOwnFingerprint(e *Env, fp, other string) {
	if fp != "" {
		fmt.Fprintf(e.Stdout, "Your fingerprint: %s\n    read it out to %s, who compares it before confirming.\n", clean(fp), other)
	}
}

func teamFoundFinish(e *Env, args []string) error {
	fs := teamFlags(e, "found finish")
	resume := fs.Bool("resume", false, "finish a founding interrupted after this vault pinned the genesis")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return teamUsage("found finish")
	}
	code, err := readTeamCode(e, pos[0])
	if err != nil {
		return err
	}
	defer secmem.Wipe(code)
	a := map[string]string{}
	if *resume {
		a["resume"] = "1"
	}
	if _, err := teamDo(e, "team-found-finish", a, code, nil); err != nil {
		return err
	}
	fmt.Fprintln(e.Stdout, "Team founded. `coffer team status` shows it; `coffer team invite` invites members.")
	return nil
}

// ---- status ----

func teamPrintStatus(e *Env, c teamAgent) error {
	var st agent.TeamStatus
	if _, err := c.Team("team-status", nil, nil, &st); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(tw, "%s\t%s\n", k, clean(v))
		}
	}
	row("team:", fmt.Sprintf("%s (id %s)", st.Team, st.TeamID))
	row("server:", st.Server)
	me := st.Me
	if me == "" {
		me = "(not a member in the verified log yet)"
	}
	row("you:", me)
	row("fingerprint:", st.Fingerprint)
	if st.TeamAdmin {
		row("team admin:", "yes")
	}
	row("scopes:", strings.Join(st.Scopes, ", "))
	row("admin of:", strings.Join(st.AdminOf, ", "))
	row("members:", strconv.Itoa(st.Members))
	log := fmt.Sprintf("size %d", st.LogSize)
	if !st.HeadTime.IsZero() {
		log += ", newest head " + st.HeadTime.Local().Format(time.RFC3339)
	}
	if st.Waiting > 0 {
		log += "; " + waitingText(st.Waiting)
	}
	row("log:", log)
	if !st.LastSync.IsZero() {
		row("last sync:", st.LastSync.Local().Format(time.RFC3339))
	}
	row("sync error:", st.SyncError)
	row("clock:", st.Clock)
	row("inbox:", fmt.Sprintf("%d access requests, %d join requests", st.Requests, st.Joins))
	row("grants:", strconv.Itoa(st.Grants))
	row("k=1-era versions:", kOneEraSummary(st))
	if err := tw.Flush(); err != nil {
		return err
	}
	missing := ""
	if st.ReceiptsMissing > 0 {
		missing = " (the server did not keep a record of your actions: tell your team admins)"
	}
	fmt.Fprintf(e.Stdout, "chain: %d records pending, %d missing%s\n", st.ReceiptsPending, st.ReceiptsMissing, missing)
	for _, a := range st.Alarms {
		fmt.Fprintf(e.Stdout, "ALARM: %s\n", clean(a))
	}
	if len(st.Stuck) > 0 {
		fmt.Fprintln(e.Stdout, "Stuck (too few admins to approve new grants; grants already made keep working; add an admin to the scope):")
		for _, s := range st.Stuck {
			fmt.Fprintf(e.Stdout, "  %s\n", clean(s))
		}
	}
	printRerequest(e, st.Rerequest)
	if len(st.KOneEra) > 0 {
		fmt.Fprintln(e.Stdout, "Written while k was 1, as the server reports it (every admin of that time held the key; raising k did not take it away): "+
			"write a new version with `coffer team edit`:")
		for _, s := range st.KOneEra {
			fmt.Fprintf(e.Stdout, "  %s\n", clean(s))
		}
	}
	return nil
}

// kOneEraSummary is status's k=1-era line. Without an item list since the
// unlock (or from an older agent, which sends none) it says "not
// checked", never "none".
func kOneEraSummary(st agent.TeamStatus) string {
	if !st.ItemsChecked {
		return "not checked (run `coffer team list` first)"
	}
	// The server's claim (BornK), not verified: never said as a fact.
	s := "none reported by the server (its claim, not verified)"
	if n := len(st.KOneEra); n > 0 {
		s = fmt.Sprintf("%d reported by the server (listed below)", n)
	}
	if st.KOneEraUnknown > 0 {
		s += fmt.Sprintf("; %d item(s) unknown (the server did not say)", st.KOneEraUnknown)
	}
	return s
}

// printRerequest says which grants a stricter policy dropped: the member
// asks for access again.
func printRerequest(e *Env, l []string) {
	if len(l) == 0 {
		return
	}
	fmt.Fprintln(e.Stdout, "Grants that no longer hold (a stricter policy needs more approvals, or an approver joined the grantee group); "+
		"request access again (`coffer team request`):")
	for _, s := range l {
		fmt.Fprintf(e.Stdout, "  %s\n", clean(s))
	}
}

// waitingText says that n log entries on the server are not yet in a
// published head: they take effect once a quorum of the witnesses
// co-signs one (spec §9.3).
func waitingText(n uint64) string {
	return fmt.Sprintf("%d log entries waiting for witnesses (appended on the server, not yet co-signed: "+
		"they take effect when the witnesses sign a head)", n)
}

func teamPrintSync(e *Env, c teamAgent) error {
	var r struct {
		LogSize   uint64   `json:"log_size"`
		Granted   int      `json:"granted"`
		Removed   int      `json:"removed"`
		Requests  int      `json:"requests"`
		Joins     int      `json:"joins"`
		Alarms    int      `json:"alarms"`
		Alerts    int      `json:"alerts"`
		Waiting   uint64   `json:"waiting"`
		Stuck     []string `json:"stuck"`
		Rerequest []string `json:"rerequest"`
	}
	if _, err := c.Team("team-sync", nil, nil, &r); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "synced: log size %d; %d new grants, %d removed; inbox: %d access requests, %d join requests\n",
		r.LogSize, r.Granted, r.Removed, r.Requests, r.Joins)
	if r.Waiting > 0 {
		fmt.Fprintf(e.Stdout, "%s\n", waitingText(r.Waiting))
	}
	if r.Alarms > 0 {
		fmt.Fprintf(e.Stdout, "ALARM: %d witness alarms: see `coffer team status`\n", r.Alarms)
	}
	if r.Alerts > 0 {
		fmt.Fprintf(e.Stdout, "%d new alerts: see `coffer team alerts`\n", r.Alerts)
	}
	if len(r.Stuck) > 0 {
		fmt.Fprintf(e.Stdout, "%d tier(s) stuck: see `coffer team status`\n", len(r.Stuck))
	}
	printRerequest(e, r.Rerequest)
	return nil
}

// teamAlerts lists the server alerts (team-alerts); --clear then removes
// the ones shown from this vault.
func teamAlerts(e *Env, args []string) error {
	fs := teamFlags(e, "alerts")
	clr := fs.Bool("clear", false, "remove the alerts shown from this vault's list")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return teamUsage("alerts")
	}
	a := map[string]string{}
	if *clr {
		a["clear"] = "1"
	}
	var r struct {
		Alerts []agent.AlertInfo `json:"alerts"`
	}
	if _, err := teamDo(e, "team-alerts", a, nil, &r); err != nil {
		return err
	}
	return teamPrintAlerts(e, r.Alerts)
}

// teamPrintAlerts prints one block per alert: its time (UTC) and rule,
// then its scope, subject, item, grant, group and source where it has
// them, its counts, the alerts to this admin dropped before it, its note
// and its chain record.
func teamPrintAlerts(e *Env, l []agent.AlertInfo) error {
	if len(l) == 0 {
		fmt.Fprintln(e.Stdout, "No alerts.")
		return nil
	}
	for i, a := range l {
		if i > 0 {
			fmt.Fprintln(e.Stdout)
		}
		fmt.Fprintf(e.Stdout, "%s  %s\n", a.Time.UTC().Format(time.RFC3339), clean(a.Rule))
		if a.Scope != "" {
			fmt.Fprintf(e.Stdout, "  scope: %s\n", clean(a.Scope))
		}
		switch {
		case a.Subject != "":
			fmt.Fprintf(e.Stdout, "  subject: %s (fingerprint %s)\n", clean(a.Subject), clean(a.Fingerprint))
		case a.SubjectID != "":
			fmt.Fprintf(e.Stdout, "  subject: key %s (not a member this vault knows)\n", clean(a.SubjectID))
		}
		switch {
		case a.ItemName != "":
			fmt.Fprintf(e.Stdout, "  item: %s (%s)\n", clean(a.ItemName), clean(a.Item))
		case a.Item != "":
			fmt.Fprintf(e.Stdout, "  item: %s\n", clean(a.Item))
		}
		for _, kv := range [][2]string{{"grant", a.Grant}, {"group", a.Group}, {"source", a.Source}} {
			if kv[1] != "" {
				fmt.Fprintf(e.Stdout, "  %s: %s\n", kv[0], clean(kv[1]))
			}
		}
		fmt.Fprintf(e.Stdout, "  count %d, suppressed %d\n", a.Count, a.Suppressed)
		if a.Dropped > 0 {
			fmt.Fprintf(e.Stdout, "  %d earlier alerts to you were dropped (too many waiting, or a full mailbox); the server's chain keeps every alert\n",
				a.Dropped)
		}
		if a.Note != "" {
			fmt.Fprintf(e.Stdout, "  note: %s\n", clean(a.Note))
		}
		if a.Chain != nil {
			fmt.Fprintf(e.Stdout, "  chain record %d\n", *a.Chain)
		} else {
			fmt.Fprintln(e.Stdout, "  not recorded in the server's chain (its record failed)")
		}
	}
	return nil
}

// ---- invites and joining ----

func teamInvite(e *Env, args []string) error {
	fs := teamFlags(e, "invite")
	scope := fs.String("scope", "", "invite to this `scope`")
	out := fs.String("out", "", "write the invite code to this new `file` (readable only by you) instead of the terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return teamUsage("invite")
	}
	o, err := openCodeOut(e, *out, "invite code")
	if err != nil {
		return err
	}
	a := map[string]string{}
	if *scope != "" {
		a["scope"] = *scope
	}
	var info struct {
		ID      string    `json:"id"`
		Scope   string    `json:"scope"`
		Expires time.Time `json:"expires"`
	}
	code, err := teamDo(e, "team-invite", a, nil, &info)
	if err != nil {
		o.abort()
		return err
	}
	where := ""
	if info.Scope != "" {
		where = fmt.Sprintf(" to scope %q", clean(info.Scope))
	}
	fmt.Fprintf(e.Stdout, "Invite %s%s, valid until %s (one use).\n", clean(info.ID), where, info.Expires.Local().Format(time.RFC3339))
	if err := o.write(e, code, "invite code", "the invite was made: cancel it with `coffer team invite cancel "+clean(info.ID)+"`"); err != nil {
		return err
	}
	fmt.Fprintln(e.Stdout, "The newcomer runs `coffer team join --code-file FILE --name NAME`. Cancel it with `coffer team invite cancel ID`.")
	return nil
}

func teamInviteCancel(e *Env, args []string) error {
	fs := teamFlags(e, "invite cancel")
	codeFile := fs.String("code-file", "", "cancel the invite whose code is in this `file` (- for stdin)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	a := map[string]string{}
	var secret []byte
	switch {
	case len(pos) == 1 && *codeFile == "":
		a["id"] = pos[0]
	case len(pos) == 0 && *codeFile != "":
		if secret, err = readTeamCode(e, *codeFile); err != nil {
			return err
		}
		defer secmem.Wipe(secret)
	default:
		return teamUsage("invite cancel")
	}
	var r struct {
		ID string `json:"id"`
	}
	if _, err := teamDo(e, "team-invite-cancel", a, secret, &r); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Invite %s cancelled.\n", clean(r.ID))
	return nil
}

// maxJoinWaitCall is the longest one team-join-wait may wait.
const maxJoinWaitCall = 600 * time.Second

func teamJoin(e *Env, args []string) error {
	fs := teamFlags(e, "join")
	codeFile := fs.String("code-file", "", "read the invite code from this `file` (- for stdin)")
	name := fs.String("name", "", "your `name` in the team")
	resume := fs.Bool("resume", false, "only wait for the admission of an earlier join")
	timeout := fs.Duration("timeout", 10*time.Minute, "how long to wait for the admission")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *timeout <= 0 {
		return usagef("--timeout must be positive")
	}
	var code []byte
	switch {
	case *resume && len(pos) == 0 && *codeFile == "" && *name == "":
	case !*resume && len(pos) == 1 && *codeFile == "" && *name != "":
		fmt.Fprintf(e.Stderr, argvCodeWarning, "--code-file")
		code = []byte(pos[0])
	case !*resume && len(pos) == 0 && *codeFile != "" && *name != "":
		if code, err = readTeamCode(e, *codeFile); err != nil {
			return err
		}
	default:
		return teamUsage("join")
	}
	defer secmem.Wipe(code)
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	if !*resume {
		var r struct {
			Fingerprint string `json:"fingerprint"`
			Team        string `json:"team"`
			Scope       string `json:"scope"`
		}
		if _, err := c.Team("team-join", map[string]string{"name": *name}, code, &r); err != nil {
			return err
		}
		where := ""
		if r.Scope != "" {
			where = fmt.Sprintf(" (scope %q)", clean(r.Scope))
		}
		fmt.Fprintf(e.Stdout, "Join request sent to team %q%s.\n\nYour fingerprint:\n\n    %s\n\n", clean(r.Team), where, clean(r.Fingerprint))
		fmt.Fprintln(e.Stdout, "Read it out to two admins of the team, in person or on a video call where you see each other;")
		fmt.Fprintln(e.Stdout, "each of them types it into `coffer team admit`.")
	}
	fmt.Fprintf(e.Stderr, "waiting up to %s for the admission...\n", *timeout)
	deadline := time.Now().Add(*timeout)
	calls := int((*timeout + maxJoinWaitCall - 1) / maxJoinWaitCall)
	var r struct {
		Admitted    bool   `json:"admitted"`
		Fingerprint string `json:"fingerprint"`
		LogSize     uint64 `json:"log_size"`
		LastError   string `json:"last_error"`
		Note        string `json:"note"`
	}
	for range calls {
		secs := max(int64((min(time.Until(deadline), maxJoinWaitCall)+time.Second-1)/time.Second), 1)
		r.LastError, r.Note = "", ""
		if _, err := c.Team("team-join-wait", map[string]string{"timeout": strconv.FormatInt(secs, 10)}, nil, &r); err != nil {
			return err
		}
		if r.Admitted {
			fmt.Fprintf(e.Stdout, "Admitted: you are a member (fingerprint %s; log verified to size %d).\n", clean(r.Fingerprint), r.LogSize)
			return nil
		}
	}
	if r.LastError != "" {
		fmt.Fprintf(e.Stderr, "last error: %s\n", clean(r.LastError))
	}
	if r.Note != "" {
		fmt.Fprintf(e.Stderr, "note: %s\n", clean(r.Note))
	}
	return fmt.Errorf("not admitted yet (fingerprint %s): run `coffer team join --resume` to wait again", clean(r.Fingerprint))
}

func teamAdmit(e *Env, args []string) error {
	fs := teamFlags(e, "admit")
	fp := fs.String("fingerprint", "", "the `fingerprint` the newcomer reads out to you")
	scope := fs.String("scope", "", "admit to this `scope` (the invite's, when it names one)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 && *fp == "" && *scope == "" {
		c, err := teamConnect(e)
		if err != nil {
			return err
		}
		defer c.Close()
		return teamPrintJoins(e, c)
	}
	if len(pos) != 1 || *fp == "" {
		return teamUsage("admit")
	}
	a := map[string]string{"join": pos[0], "fingerprint": *fp}
	if *scope != "" {
		a["scope"] = *scope
	}
	var r struct {
		Step        string `json:"step"`
		ID          string `json:"id"`
		Change      string `json:"change"`
		LogEntry    uint64 `json:"log_entry"`
		Fingerprint string `json:"fingerprint"`
	}
	if _, err := teamDo(e, "team-admit", a, nil, &r); err != nil {
		return err
	}
	if r.Step == "admitted" {
		fmt.Fprintf(e.Stdout, "Admitted %s (log entry %d).\n", clean(r.Fingerprint), r.LogEntry)
		return nil
	}
	fmt.Fprintf(e.Stdout, "Admission proposed: %s (id %s).\n", clean(r.Change), clean(r.ID))
	fmt.Fprintln(e.Stdout, "A second admin must compare the fingerprint with the newcomer and run `coffer team admit JOINID --fingerprint F` within 7 days.")
	return nil
}

func teamPrintJoins(e *Env, c teamAgent) error {
	var l []agent.JoinInfo
	if _, err := c.Team("team-admit-list", nil, nil, &l); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "JOINID\tNAME (CLAIMED)\tFINGERPRINT\tSCOPE\tINVITED BY\tTIME")
	for _, j := range l {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(j.ID), clean(j.Name), clean(j.Fingerprint), clean(j.Scope),
			clean(j.InvitedBy), j.Time.Local().Format(time.RFC3339))
	}
	return tw.Flush()
}

// ---- governance ----

// teamPropose proposes change. nargs is its positionals: 1 SCOPE, 2 SCOPE
// MEMBER, 0 MEMBER (member-remove also takes --scope).
func teamPropose(change string, nargs int) func(*Env, []string) error {
	sub := map[string]string{"scope-create": "scope create", "scope-delete": "scope delete", "scope-admin-add": "scope admin add",
		"scope-admin-remove": "scope admin remove", "member-remove": "remove", "team-admin-add": "admin add",
		"team-admin-remove": "admin remove"}[change]
	return func(e *Env, args []string) error {
		fs := teamFlags(e, sub)
		var scope *string
		if change == "member-remove" {
			scope = fs.String("scope", "", "remove from this `scope` only")
		}
		pos, err := parse(fs, args)
		if err != nil {
			return err
		}
		a := map[string]string{"change": change}
		switch nargs {
		case 1:
			if len(pos) != 1 || pos[0] == "" {
				return teamUsage(sub)
			}
			a["scope"] = pos[0]
		case 2:
			if len(pos) != 2 || pos[0] == "" || pos[1] == "" {
				return teamUsage(sub)
			}
			a["scope"], a["member"] = pos[0], pos[1]
		default:
			if len(pos) != 1 || pos[0] == "" {
				return teamUsage(sub)
			}
			a["member"] = pos[0]
			if scope != nil && *scope != "" {
				a["scope"] = *scope
			}
		}
		return teamProposeSend(e, a)
	}
}

// teamProposeSend sends a team-propose and prints what was proposed and
// how the second admin co-signs.
func teamProposeSend(e *Env, a map[string]string) error {
	var p agent.PendingInfo
	if _, err := teamDo(e, "team-propose", a, nil, &p); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Proposed: %s\nid %s\n", clean(p.Change), clean(p.ID))
	fmt.Fprintln(e.Stdout, "A second admin must run `coffer team cosign ID` within 7 days.")
	return nil
}

// teamGroupPropose proposes a group change: group-create (SCOPE/NAME),
// group-delete (SCOPE/NAME), group-add and group-remove (SCOPE/NAME
// MEMBER...: one group-members change). A create draws the group's
// 16-byte id here, once, and sends it as Arg id: shownAgent clones the
// args, so the preview and the real run carry the same id (PF3-2).
func teamGroupPropose(kind string) func(*Env, []string) error {
	sub := map[string]string{"group-create": "group create", "group-delete": "group delete", "group-add": "group add",
		"group-remove": "group remove"}[kind]
	return func(e *Env, args []string) error {
		pos, err := parse(teamFlags(e, sub), args)
		if err != nil {
			return err
		}
		if len(pos) == 0 {
			return teamUsage(sub)
		}
		scope, name, ok := splitRef(pos[0])
		if !ok || !validGroupName(name) {
			return teamUsage(sub)
		}
		a := map[string]string{"scope": scope, "group": name}
		switch kind {
		case "group-create", "group-delete":
			if len(pos) != 1 {
				return teamUsage(sub)
			}
			a["change"] = kind
			if kind == "group-create" {
				var id [16]byte
				if _, err := rand.Read(id[:]); err != nil {
					return fmt.Errorf("drawing the group id: %w", err)
				}
				a["id"] = hex.EncodeToString(id[:])
			}
		default:
			members := pos[1:]
			if len(members) == 0 {
				return teamUsage(sub)
			}
			if len(members) > teamlog.MaxGroupBatch {
				return usagef("%d members in one change, at most %d: split the list", len(members), teamlog.MaxGroupBatch)
			}
			for _, m := range members {
				if m == "" || strings.Contains(m, ",") {
					return usagef("member %q: give each member as its own argument, a name or key id without a comma", clean(m))
				}
			}
			a["change"] = "group-members"
			if kind == "group-add" {
				a["add"] = strings.Join(members, ",")
			} else {
				a["remove"] = strings.Join(members, ",")
			}
		}
		return teamProposeSend(e, a)
	}
}

// teamGroups lists the groups (team-groups); --keys also asks whether each
// readable group key is at its current re-key count.
func teamGroups(e *Env, args []string) error {
	fs := teamFlags(e, "groups")
	keys := fs.Bool("keys", false, "also check whether each group's key is ready (one request per group you may read)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return teamUsage("groups")
	}
	a := map[string]string{}
	if len(pos) == 1 {
		a["scope"] = pos[0]
	}
	if *keys {
		a["keys"] = "1"
	}
	var l []agent.GroupInfo
	if _, err := teamDo(e, "team-groups", a, nil, &l); err != nil {
		return err
	}
	return teamPrintGroups(e, l, *keys)
}

// countNoun is n with the noun that fits it: "1 member", "2 members".
func countNoun(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func teamPrintGroups(e *Env, l []agent.GroupInfo, keys bool) error {
	if len(l) == 0 {
		fmt.Fprintln(e.Stdout, "No groups.")
		return nil
	}
	for _, g := range l {
		names := make([]string, len(g.Members))
		for i, m := range g.Members {
			names[i] = clean(m)
		}
		fmt.Fprintf(e.Stdout, "%s/%s (id %s), rekey %d\n", clean(g.Scope), clean(g.Name), clean(g.ID), g.Rekey)
		members := countNoun(len(names), "member", "members")
		if len(names) > 0 {
			members += ": " + strings.Join(names, ", ")
		}
		fmt.Fprintf(e.Stdout, "    %s\n", members)
		in := "you are not in it"
		if g.Member {
			in = "you are in it"
		}
		fmt.Fprintf(e.Stdout, "    %s; %s outside it\n", in, countNoun(g.Approvers, "admin", "admins"))
		if keys {
			switch {
			case g.KeyCapped:
				fmt.Fprintf(e.Stdout, "    key not checked: %s\n", clean(g.KeyError))
			case g.KeyError != "":
				fmt.Fprintf(e.Stdout, "    key check failed: %s\n", clean(g.KeyError))
			case g.KeyReady == nil:
				fmt.Fprintln(e.Stdout, "    key: not shown to you")
			case *g.KeyReady:
				fmt.Fprintln(e.Stdout, "    key ready")
			default:
				fmt.Fprintln(e.Stdout, "    re-keying: a new grant waits for the new key")
			}
		}
		// A failed key check stands alone (follow-up C1): no count warning
		// next to it. The cap (KeyCapped) keeps it: the count comes from
		// the verified state, not the key check (review M3).
		if g.NeedK > 0 && g.Approvers < g.NeedK && !(keys && g.KeyError != "" && !g.KeyCapped) {
			fmt.Fprintf(e.Stdout, "    warning: %s outside it, fewer than the %d a grant to it needs "+
				"(counted against the policy k; an older version's k may be higher)\n",
				countNoun(g.Approvers, "admin", "admins"), g.NeedK)
		}
	}
	return nil
}

// ---- approval policy (§6.5) ----

func teamPolicy(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "policy"), args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return teamUsage("policy")
	}
	a := map[string]string{}
	if len(pos) == 1 && pos[0] != "" {
		a["scope"] = pos[0]
	}
	var l []agent.PolicyInfo
	if _, err := teamDo(e, "team-policy", a, nil, &l); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SCOPE\tTIER\tAPPROVALS\tCEILING\tREASON\tADMINS")
	stuck := 0
	for _, p := range l {
		reason := "optional"
		if p.ReasonRequired {
			reason = "required"
		}
		admins := strconv.Itoa(p.Admins)
		if p.Stuck {
			admins += " (stuck: needs " + strconv.Itoa(p.K+1) + ")"
			stuck++
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", clean(p.Scope), clean(p.Tier), p.K, policyCeilingText(p.Ceiling), reason, admins)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if stuck > 0 {
		fmt.Fprintf(e.Stdout, "%s: no new grants can be approved there until the scope has more admins; grants already made keep working.\n",
			stuckCount(stuck))
	}
	return nil
}

// policyCeilingText says a PolicyInfo ceiling ("until-revoked", or a Go
// duration) in words.
func policyCeilingText(s string) string {
	if s == "until-revoked" {
		return "until revoked"
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return ceilingText(d)
	}
	return clean(s)
}

// stuckCount is "1 tier stuck" / "N tiers stuck".
func stuckCount(n int) string {
	if n == 1 {
		return "1 tier stuck"
	}
	return fmt.Sprintf("%d tiers stuck", n)
}

func teamPolicySet(e *Env, args []string) error {
	fs := teamFlags(e, "policy set")
	k := fs.Int("k", 0, "approvals needed per grant (`N`, at most the scope's admins minus one)")
	ceiling := fs.String("ceiling", "", "the longest a grant may last (`DUR`: 8h, 2d; whole seconds)")
	untilRevoked := fs.Bool("until-revoked", false, "no ceiling (standard tier only)")
	reasonReq := fs.Bool("reason-required", false, "an approval must give a reason")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 || pos[0] == "" || (pos[1] != "standard" && pos[1] != "sensitive") {
		return teamUsage("policy set")
	}
	if *ceiling != "" && *untilRevoked {
		return usagef("--ceiling and --until-revoked exclude each other")
	}
	a := map[string]string{"change": "policy-set", "scope": pos[0], "tier": pos[1]}
	setK := false
	fs.Visit(func(f *flag.Flag) { setK = setK || f.Name == "k" })
	if setK {
		if *k < 1 {
			return usagef("--k wants a number of approvals of at least 1, got %d", *k)
		}
		a["k"] = strconv.Itoa(*k)
	}
	switch {
	case *untilRevoked:
		a["ceiling"] = "until-revoked"
	case *ceiling != "":
		d, err := teamDuration(*ceiling)
		if err != nil {
			return usagef("--ceiling wants a positive duration of whole seconds like 8h or 2d, got %q", *ceiling)
		}
		if d%time.Second != 0 {
			return usagef("--ceiling wants whole seconds, got %q", *ceiling)
		}
		a["ceiling"] = d.String()
	}
	if *reasonReq {
		a["reason-required"] = "1"
	}
	return teamProposeSend(e, a)
}

func teamPrintPending(e *Env, c teamAgent) error {
	var l []agent.PendingInfo
	if _, err := c.Team("team-pending", nil, nil, &l); err != nil {
		return err
	}
	for _, p := range l {
		fmt.Fprintf(e.Stdout, "%s\n    %s\n    proposed by %s, expires %s\n    signatures %s\n", clean(p.ID), clean(p.Change), clean(p.Proposer),
			p.Expires.Local().Format(time.RFC3339), signaturesText(p))
	}
	return nil
}

// signaturesText is a pending change's "H/N (signers)"; N is "?" when the
// agent could not count it on its verified state (the rules refuse it).
func signaturesText(p agent.PendingInfo) string {
	need := "?"
	if p.Need > 0 {
		need = strconv.Itoa(p.Need)
	}
	names := make([]string, len(p.Signed))
	for i, n := range p.Signed {
		names[i] = clean(n)
	}
	return fmt.Sprintf("%d/%s (%s)", p.Have, need, strings.Join(names, ", "))
}

func teamCosign(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "cosign"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] == "" {
		return teamUsage("cosign")
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	// What is being signed, as the agent describes it (a policy: the
	// current one next to the proposed), is printed before the agent's own
	// confirmation prompt. The CLI never answers that prompt.
	// Fail closed: a change that was not shown is never co-signed.
	var pending []agent.PendingInfo
	if _, err := c.Team("team-pending", nil, nil, &pending); err != nil {
		return fmt.Errorf("not co-signing: cannot list the proposed changes to show you this one: %w", err)
	}
	shown := false
	for _, p := range pending {
		if p.ID == pos[0] && strings.TrimSpace(clean(p.Change)) != "" {
			fmt.Fprintf(e.Stdout, "Change to co-sign: %s\n    proposed by %s; confirm it in the prompt that follows.\n",
				clean(p.Change), clean(p.Proposer))
			shown = true
		}
	}
	if !shown {
		return fmt.Errorf("not co-signing: change %s is not in `coffer team pending` with a description to show you "+
			"(expired, or the log moved)", clean(pos[0]))
	}
	var r struct {
		Applied  bool   `json:"applied"`
		Have     int    `json:"have"`
		Need     int    `json:"need"`
		LogEntry uint64 `json:"log_entry"`
	}
	if _, err := c.Team("team-cosign", map[string]string{"id": pos[0]}, nil, &r); err != nil {
		return err
	}
	if r.Applied {
		fmt.Fprintf(e.Stdout, "Co-signed. Applied at log index %d.\n", r.LogEntry)
		return nil
	}
	more, admins := r.Need-r.Have, "admins"
	if more == 1 {
		admins = "admin"
	}
	fmt.Fprintf(e.Stdout, "Co-signed: %d of %d signatures; %d more %s must co-sign.\n", r.Have, r.Need, more, admins)
	return nil
}

// ---- items ----

func teamAdd(e *Env, args []string) error {
	fs := teamFlags(e, "add")
	tier := fs.String("tier", "", "standard or sensitive")
	from := fs.String("from", "", "the personal `item` whose fields the team item gets")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *from == "" || (*tier != "standard" && *tier != "sensitive") {
		return teamUsage("add")
	}
	scope, name, ok := splitRef(pos[0])
	if !ok {
		return usagef("a new team item is named SCOPE/NAME, got %q", pos[0])
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	content, err := contentFromPersonal(e, c, *from)
	if err != nil {
		return err
	}
	defer secmem.Wipe(content)
	var r struct {
		Item string `json:"item"`
		V    string `json:"v"`
	}
	if _, err := c.Team("team-put", map[string]string{"scope": scope, "name": name, "tier": *tier}, content, &r); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Added %s/%s (id %s, version %s).\n", clean(scope), clean(name), clean(r.Item), clean(r.V))
	return nil
}

func teamEdit(e *Env, args []string) error {
	fs := teamFlags(e, "edit")
	from := fs.String("from", "", "the personal `item` whose fields the new version gets")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *from == "" || !validRef(pos[0]) {
		return teamUsage("edit")
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	it, found, err := resolveItem(c, pos[0])
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("no team item %s in your scopes", clean(pos[0]))
	}
	content, err := contentFromPersonal(e, c, *from)
	if err != nil {
		return err
	}
	defer secmem.Wipe(content)
	var r struct {
		Item string `json:"item"`
		V    string `json:"v"`
	}
	// Only the id and version: the agent keeps the item's exact stored name
	// and scope (it.Name and it.Scope are display forms, cleaned).
	a := map[string]string{"item": it.ID, "base": strconv.FormatUint(it.V, 10)}
	if _, err := c.Team("team-put", a, content, &r); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Wrote version %s of %s/%s.\n", clean(r.V), clean(it.Scope), clean(it.Name))
	return nil
}

func teamList(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "list"), args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return teamUsage("list")
	}
	var l []agent.TeamItemInfo
	if _, err := teamDo(e, "team-list", nil, nil, &l); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ITEM\tID\tTIER\tVERSION\tAUTHOR\tNOTE")
	for _, it := range l {
		if len(pos) == 1 && it.Scope != pos[0] || it.Decoy { // decoys: team decoys
			continue
		}
		name := it.Name
		if name == "" {
			name = "(name not known here)"
		}
		fmt.Fprintf(tw, "%s/%s\t%s\t%s\t%d\t%s\t%s\n", clean(it.Scope), clean(name), clean(it.ID), clean(it.Tier), it.V, clean(it.Author),
			kOneEraNote(it))
	}
	return tw.Flush()
}

// kOneEraNote marks a version written while its tier's k was 1, in a tier
// whose k is above 1 now: every admin of that time held its key, and
// raising k did not take that away (known limitations §57). A version
// whose k when written is unknown (an older agent or server) is marked
// so, never left blank as if safe.
func kOneEraNote(it agent.TeamItemInfo) string {
	switch era, known := it.KOneEra(); {
	case !known:
		return "k when written unknown"
	case era:
		return "written at k=1 (server says): edit it (team edit)"
	}
	return ""
}

// ---- access ----

func teamRequest(e *Env, args []string) error {
	fs := teamFlags(e, "request")
	forS := fs.String("for", "", "how long (`DUR`: 8h, 90m, 2d)")
	group := fs.String("group", "", "ask for the grant to go to your group `NAME` of the item's scope (all its members use it)")
	reason := fs.String("reason", "", "why (encrypted to the admins who may approve; the server cannot read it)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	groupSet := false
	fs.Visit(func(f *flag.Flag) { groupSet = groupSet || f.Name == "group" })
	if len(pos) != 1 || *forS == "" || !validRef(pos[0]) || groupSet && !validGroupName(*group) {
		return teamUsage("request")
	}
	d, err := teamDuration(*forS)
	if err != nil {
		return err
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	it, found, err := resolveItem(c, pos[0])
	if err != nil {
		return err
	}
	if found {
		if err := checkCeiling(pos[0], it, d); err != nil {
			return err
		}
	}
	a := map[string]string{"item": it.ID, "duration": d.String()}
	if *reason != "" {
		a["reason"] = *reason
	}
	if *group != "" {
		a["group"] = *group // team-request raises no prompt: no preview (PF3-9)
	}
	var r struct {
		Request string `json:"request"`
	}
	if _, err := c.Team("team-request", a, nil, &r); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Request %s sent; an admin of the scope approves it with `coffer team approve`.\n", clean(r.Request))
	return nil
}

func teamPrintRequests(e *Env, c teamAgent) error {
	var l []agent.RequestInfo
	if _, err := c.Team("team-requests", nil, nil, &l); err != nil {
		return err
	}
	for _, q := range l {
		name := q.Name
		if name == "" {
			name = "(name not known here)"
		}
		fmt.Fprintf(e.Stdout, "%s\n    %s (item %s) for %s\n    by %s, fingerprint %s\n", clean(q.ID), clean(name), clean(q.Item),
			clean(q.Want), clean(q.Requester), clean(q.Fingerprint))
		if q.Group != "" {
			fmt.Fprintf(e.Stdout, "    group %s\n", clean(q.Group))
		}
		if q.Reason != "" {
			fmt.Fprintf(e.Stdout, "    reason: %s\n", clean(q.Reason))
		}
		if line := approvalsLine(q); line != "" {
			fmt.Fprintf(e.Stdout, "    %s\n", line)
		}
	}
	return nil
}

// approvalsLine says how far a request's pending grant is (empty: no
// approval yet). A request this admin approved already is waiting for
// another admin and is not offered for approval again.
func approvalsLine(q agent.RequestInfo) string {
	if q.Approvals == 0 && !q.Mine {
		return ""
	}
	line := fmt.Sprintf("approved %d", q.Approvals)
	if q.Need > 0 {
		line += fmt.Sprintf("/%d", q.Need)
	}
	if len(q.Approvers) > 0 {
		names := make([]string, len(q.Approvers))
		for i, a := range q.Approvers {
			names[i] = clean(a)
		}
		line += " by " + strings.Join(names, ", ")
	}
	if q.Mine {
		line += "; you approved it: waiting for"
		if more := q.Need - q.Approvals; q.Need > 0 && more > 0 {
			line += fmt.Sprintf(" %d more approval(s) from other admins", more)
		} else {
			line += " another admin"
		}
	} else if q.Need > q.Approvals {
		line += fmt.Sprintf("; needs %d more: `coffer team approve %s` adds yours", q.Need-q.Approvals, clean(q.ID))
	}
	return line
}

func teamApprove(e *Env, args []string) error {
	fs := teamFlags(e, "approve")
	forS := fs.String("for", "", "how long (`DUR`: 8h, 90m, 2d)")
	reason := fs.String("reason", "", "why (required for sensitive items; encrypted to the member and the scope's admins)")
	edit := fs.Bool("edit", false, "also allow writing new versions")
	once := fs.Bool("once", false, "one use (the default)")
	unlimited := fs.Bool("unlimited", false, "any number of uses until the grant ends, kept on the member's device")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] == "" || *forS == "" || *once && *unlimited {
		return teamUsage("approve")
	}
	d, err := teamDuration(*forS)
	if err != nil {
		return err
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	// The tier's ceiling, when the request and its item are known here.
	var reqs []agent.RequestInfo
	if _, err := c.Team("team-requests", nil, nil, &reqs); err != nil {
		return err
	}
	for _, q := range reqs {
		if q.ID != pos[0] {
			continue
		}
		it, found, err := resolveItem(c, q.Item)
		if err != nil {
			return err
		}
		if found {
			if err := checkCeiling("request "+pos[0], it, d); err != nil {
				return err
			}
		}
		if q.Mine {
			return fmt.Errorf("you approved request %s already%s; another admin must run `coffer team approve %s`",
				clean(pos[0]), approvedOfText(q), clean(pos[0]))
		}
	}
	a := map[string]string{"request": pos[0], "duration": d.String()}
	switch {
	case *unlimited:
		a["uses"] = "0"
	case *once:
		a["uses"] = "1"
	case !*edit:
		// No term flag: join the pending grant on its terms. The agent
		// reads a missing join=1 as "default terms given" and would
		// refuse against a pending grant with other terms.
		a["join"] = "1"
	}
	if *edit {
		a["edit"] = "1"
		if _, ok := a["uses"]; !ok {
			a["uses"] = "1" // as before: --edit alone is one use with edit rights
		}
	}
	if *unlimited {
		fmt.Fprintf(e.Stderr, "WARNING: --unlimited: the member may use the item any number of times for %s, from a copy kept "+
			"on their device; a revoke takes effect only at their next sync.\n", d)
	}
	if *reason != "" {
		a["reason"] = *reason
	}
	var r struct {
		Grant     string `json:"grant"`
		Approvals int    `json:"approvals"`
		Need      int    `json:"need"`
	}
	if _, err := c.Team("team-approve", a, nil, &r); err != nil {
		return err
	}
	switch {
	case r.Need > 1 && r.Approvals < r.Need:
		fmt.Fprintf(e.Stdout, "Approval recorded (%d of %d); another admin must run `coffer team approve %s`.\n",
			r.Approvals, r.Need, clean(pos[0]))
	case r.Need > 1:
		fmt.Fprintf(e.Stdout, "Grant %s complete (%d of %d) and delivered.\n", clean(r.Grant), r.Approvals, r.Need)
	default:
		fmt.Fprintf(e.Stdout, "Grant %s delivered.\n", clean(r.Grant))
	}
	return nil
}

// approvedOfText is " (approved 1 of 2)" for a request with a pending
// grant.
func approvedOfText(q agent.RequestInfo) string {
	if q.Need > 0 {
		return fmt.Sprintf(" (%d of %d)", q.Approvals, q.Need)
	}
	return ""
}

func teamPrintGrants(e *Env, c teamAgent) error {
	var l []agent.GrantInfo
	if _, err := c.Team("team-grants", nil, nil, &l); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "GRANT\tITEM\tVERSION\tUSES\tRIGHTS\tUNTIL\tAPPROVED BY")
	for _, g := range l {
		name := g.Name
		if name == "" {
			name = g.Item
		}
		uses := "unlimited"
		if g.Uses > 0 {
			uses = strconv.FormatUint(uint64(g.Uses), 10)
		}
		rights := "use"
		if g.Edit {
			rights = "use+edit"
		}
		if g.Group != "" {
			rights += ", group " + clean(g.Group)
		}
		approvers := make([]string, len(g.Approvers))
		for i, a := range g.Approvers {
			approvers[i] = clean(a)
		}
		fmt.Fprintf(tw, "%s\t%s/%s\t%d\t%s\t%s\t%s\t%s\n", clean(g.ID), clean(g.Scope), clean(name), g.V, uses, rights,
			g.NotAfter.Local().Format(time.RFC3339), strings.Join(approvers, ", "))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, g := range l {
		if g.Reason != "" {
			fmt.Fprintf(e.Stdout, "reason of %s: %s\n", clean(g.ID), clean(g.Reason))
		}
	}
	return nil
}

// usedNote follows every failure after team-get or team-copy released an
// item: the grant use is spent even though nothing was delivered.
const usedNote = "this use of your grant was spent (the item was released and audited)"

// teamOpen fetches the team item ref through op (team-get, team-copy):
// its content (the caller wipes it) and the field asked for. The agent
// only stores content that decodes (items.DecodeContent), so a failure
// here is an item from a newer coffer or a mistyped field.
func teamOpen(c teamAgent, op, ref, field string) ([]byte, items.Field, error) {
	it, _, err := resolveItem(c, ref)
	if err != nil {
		return nil, items.Field{}, err
	}
	content, err := c.Team(op, map[string]string{"item": it.ID}, nil, nil)
	if err != nil {
		return nil, items.Field{}, err
	}
	fs, err := items.DecodeContent(content)
	if err != nil {
		secmem.Wipe(content)
		return nil, items.Field{}, fmt.Errorf("%w; %s", err, usedNote)
	}
	f, err := pickField(fs, field)
	if err != nil {
		secmem.Wipe(content)
		return nil, items.Field{}, fmt.Errorf("%w; %s", err, usedNote)
	}
	return content, f, nil
}

func teamGet(e *Env, args []string) error {
	fs := teamFlags(e, "get")
	force := fs.Bool("force", false, "allow writing the value to a stdout that is not a terminal (a pipe or file)")
	reveal := fs.Bool("reveal", false, "allow printing the value to a terminal")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 || !validRef(pos[0]) {
		return teamUsage("get")
	}
	field := ""
	if len(pos) == 2 {
		field = pos[1]
	}
	// Refused before the agent is asked: a one-use grant is not spent.
	tty := e.StdoutTTY()
	switch {
	case tty && !*reveal:
		return errors.New("refusing to print a team secret to a terminal: use `coffer team copy`, or add --reveal")
	case !tty && !*force:
		return errors.New("refusing to write a team secret to standard output, which is not a terminal (a log, pipe " +
			"or file would keep it): add --force, or use `coffer team copy`")
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	content, f, err := teamOpen(c, "team-get", pos[0], field)
	if err != nil {
		return err
	}
	defer secmem.Wipe(content)
	if !tty {
		if _, err := e.Stdout.Write(f.Value); err != nil {
			return fmt.Errorf("%w; %s", err, usedNote)
		}
		return nil
	}
	// Another member wrote it: no terminal control sequences. Such a value
	// is shown escaped (Go quoted) rather than refused, as the use is spent.
	if clean(string(f.Value)) != string(f.Value) {
		fmt.Fprintln(e.Stdout, strconv.Quote(string(f.Value)))
		fmt.Fprintln(e.Stderr, "note: the value holds control characters, shown escaped above (Go quoted); "+
			"use --force with a pipe for the raw bytes")
		return nil
	}
	if _, err := e.Stdout.Write(f.Value); err != nil {
		return fmt.Errorf("%w; %s", err, usedNote)
	}
	fmt.Fprintln(e.Stdout)
	return nil
}

func teamCopy(e *Env, args []string) error {
	fs := teamFlags(e, "copy")
	noClear := fs.Bool("no-clear", false, "do not clear the clipboard after 30 s")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 || !validRef(pos[0]) {
		return teamUsage("copy")
	}
	field := ""
	if len(pos) == 2 {
		field = pos[1]
	}
	if a, ok := e.Clipboard.(interface{ Available() error }); ok {
		if err := a.Available(); err != nil {
			return err // before releasing anything
		}
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	content, f, err := teamOpen(c, "team-copy", pos[0], field)
	if err != nil {
		return err
	}
	defer secmem.Wipe(content)
	if bytes.IndexByte(f.Value, 0) >= 0 || !utf8.Valid(f.Value) {
		// The clipboard carries text (audit C-14).
		return fmt.Errorf("the value was NOT copied: it contains a NUL or is not valid UTF-8 text, which the clipboard "+
			"cannot carry unchanged; %s. Use `coffer team get --force` with a pipe next time", usedNote)
	}
	if err := copyToClipboard(e, bytes.Clone(f.Value), *noClear); err != nil {
		var xe exitError
		if errors.As(err, &xe) {
			return err // interrupted after the copy: cleared or left, as it said
		}
		return fmt.Errorf("%w; %s", err, usedNote)
	}
	return nil
}

// ---- reset ----

func teamReset(e *Env, args []string) error {
	fs := teamFlags(e, "reset")
	abandon := fs.Bool("abandon", false, "also delete an active member identity (cannot be undone)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return teamUsage("reset")
	}
	a := map[string]string{}
	if *abandon {
		a["abandon"] = "1"
	}
	var r struct {
		Reset string `json:"reset"`
	}
	if _, err := teamDo(e, "team-reset", a, nil, &r); err != nil {
		if !*abandon && strings.Contains(err.Error(), "abandon=1") {
			return fmt.Errorf("%w (to delete it anyway: `coffer team reset --abandon`)", err)
		}
		return err
	}
	if r.Reset == "abandon" {
		fmt.Fprintln(e.Stdout, "Team identity abandoned and deleted. The team lists you until an admin removes you.")
		return nil
	}
	fmt.Fprintln(e.Stdout, "Unfinished team identity deleted.")
	return nil
}

// teamAlertRules prints the alert thresholds in force (team-alert-rules):
// each rule with its values, "(default)" where they are the defaults, who
// signed them, and each change waiting with its signatures.
func teamAlertRules(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "alerts rules"), args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return teamUsage("alerts rules")
	}
	var r agent.AlertRulesInfo
	if _, err := teamDo(e, "team-alert-rules", nil, nil, &r); err != nil {
		return err
	}
	switch {
	case r.Unverified != "":
		fmt.Fprintf(e.Stdout, "WARNING: the thresholds the server holds (seq %d) do not verify: %s\n", r.Seq, clean(r.Unverified))
	case r.Seq == 0:
		fmt.Fprintln(e.Stdout, "Alert thresholds (defaults: no change applied):")
	default:
		fmt.Fprintf(e.Stdout, "Alert thresholds (seq %d, signed by %s):\n", r.Seq, clean(strings.Join(r.Signers, ", ")))
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	for _, x := range r.Rules {
		vals := []string{fmt.Sprintf("n %d", x.N)}
		if x.Window > 0 {
			vals = append(vals, fmt.Sprintf("window %s (%d s)", time.Duration(x.Window)*time.Second, x.Window))
		}
		if x.Share > 0 {
			vals = append(vals, fmt.Sprintf("share %d %%", x.Share))
		}
		if x.Part > 0 {
			vals = append(vals, fmt.Sprintf("part %d %%", x.Part))
		}
		line := strings.Join(vals, ", ")
		if x.Default {
			line += " (default)"
		}
		fmt.Fprintf(tw, "  %s\t%s\n", clean(x.Rule), line)
	}
	tw.Flush()
	for _, p := range r.Pending {
		fmt.Fprintf(e.Stdout, "Change waiting: seq %d, signed %d of %d (%s)\n", p.Seq, p.Have, p.Need, clean(strings.Join(p.Signers, ", ")))
		if p.Unverified != "" {
			fmt.Fprintf(e.Stdout, "  does not verify: %s\n", clean(p.Unverified))
		}
		for _, c := range p.Changes {
			fmt.Fprintf(e.Stdout, "  %s\n", clean(c))
		}
	}
	return nil
}

// teamWindow parses an alert window: a Go duration (90m, 2h) or a whole
// number of days (7d), positive and whole seconds; it returns seconds.
func teamWindow(s string) (uint32, error) {
	bad := usagef("--window wants a positive whole number of seconds as a duration like 10m, 2h or 7d, got %q", s)
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseUint(n, 10, 16)
		if err != nil || days == 0 {
			return 0, bad
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, bad
		}
	}
	if d <= 0 || d%time.Second != 0 || d/time.Second > math.MaxUint32 {
		return 0, bad
	}
	return uint32(d / time.Second), nil
}

// teamAlertRulesSet signs a tightening of one rule's thresholds
// (team-alert-rules-set): only the flags given are sent, and the agent
// builds the same change for each team admin who runs it.
func teamAlertRulesSet(e *Env, args []string) error {
	fs := teamFlags(e, "alerts rules set")
	n := fs.String("n", "", "the rule's count N (lower is stricter)")
	window := fs.String("window", "", "the rule's window, like 10m, 2h or 7d (longer is stricter)")
	share := fs.String("share", "", "the rule's share, in percent")
	part := fs.String("part", "", "late-use's part of the grant's window, in percent (higher is stricter)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] == "" {
		return teamUsage("alerts rules set")
	}
	a := map[string]string{"rule": pos[0]}
	for k, v := range map[string]string{"n": *n, "share": *share, "part": *part} {
		if v != "" {
			a[k] = v
		}
	}
	if *window != "" {
		w, err := teamWindow(*window)
		if err != nil {
			return err
		}
		a["window"] = strconv.FormatUint(uint64(w), 10)
	}
	var r struct {
		Applied bool `json:"applied"`
		Have    int  `json:"have"`
		Need    int  `json:"need"`
	}
	if _, err := teamDo(e, "team-alert-rules-set", a, nil, &r); err != nil {
		return err
	}
	if r.Applied {
		fmt.Fprintln(e.Stdout, "Applied")
		return nil
	}
	fmt.Fprintf(e.Stdout, "Signed: %d of %d signatures (a second team admin runs the same command)\n", r.Have, r.Need)
	return nil
}

// decoyWarning is printed before a mark's prompt (F23): the item existed
// before its mark, so its scope's members may have listed it, and seeing
// it leave their list can tell them.
const decoyWarning = "members may have seen this item in their list; it will disappear from it"

// teamDecoySet marks (or unmarks) a team item as a decoy
// (team-decoy-set): the agent builds the same setting for each admin of
// the scope who runs it.
func teamDecoySet(mark bool) func(e *Env, args []string) error {
	name := "decoy unmark"
	if mark {
		name = "decoy mark"
	}
	return func(e *Env, args []string) error {
		pos, err := parse(teamFlags(e, name), args)
		if err != nil {
			return err
		}
		if len(pos) != 1 || !validRef(pos[0]) {
			return teamUsage(name)
		}
		c, err := teamConnect(e)
		if err != nil {
			return err
		}
		defer c.Close()
		it, found, err := resolveItem(c, pos[0])
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("no team item %s in your scopes", clean(pos[0]))
		}
		if mark && it.V > 0 && !it.Decoy {
			fmt.Fprintf(e.Stderr, "Warning: %s/%s has a version from before this mark: %s.\n", clean(it.Scope), clean(it.Name), decoyWarning)
		}
		var r struct {
			Applied bool `json:"applied"`
			Have    int  `json:"have"`
			Need    int  `json:"need"`
		}
		if _, err := c.Team("team-decoy-set", map[string]string{"item": it.ID, "decoy": strconv.FormatBool(mark)}, nil, &r); err != nil {
			return err
		}
		if r.Applied {
			fmt.Fprintln(e.Stdout, "Applied")
			return nil
		}
		fmt.Fprintf(e.Stdout, "Signed: %d of %d signatures (a second admin of %s runs the same command)\n", r.Have, r.Need, clean(it.Scope))
		return nil
	}
}

// teamDecoys lists the decoys of the scopes the caller administers
// (team-decoys), and the changes waiting.
func teamDecoys(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "decoys"), args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return teamUsage("decoys")
	}
	a := map[string]string{}
	if len(pos) == 1 {
		a["scope"] = pos[0]
	}
	var l []agent.DecoyInfo
	if _, err := teamDo(e, "team-decoys", a, nil, &l); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ITEM\tID\tSTATE\tSEQ\tSIGNED BY\tNOTE")
	for _, d := range l {
		name := d.Name
		if name == "" {
			name = "(name not known here)"
		}
		state := "decoy"
		if !d.Decoy {
			state = "not a decoy"
		}
		if d.Pending {
			state = "waiting: mark"
			if !d.Decoy {
				state = "waiting: unmark"
			}
			state += fmt.Sprintf(" (%d of %d)", d.Have, d.Need)
		}
		note := ""
		if d.Unverified != "" {
			note = "does not verify: " + d.Unverified
		}
		fmt.Fprintf(tw, "%s/%s\t%s\t%s\t%d\t%s\t%s\n", clean(d.Scope), clean(name), clean(d.Item), state, d.Seq,
			clean(strings.Join(d.Signers, ", ")), clean(note))
	}
	return tw.Flush()
}

// ---- rotation lists and the emergency stop (P6-16, P6-1) ----

// emergencyStopRefused is `team emergency-stop`'s answer until security
// keys exist (plan 4, P6-1).
const emergencyStopRefused = "refused: the emergency stop needs two team admins' security keys, which this version does not support " +
	"(plan 4). The versions released in the last 90 days: coffer team rotate-list --released"

// teamEmergencyStop refuses at once (P6-1): the stop needs two team
// admins' security keys, so nothing is asked of the agent and nothing is
// prompted. The exit code is a refused team change's.
func teamEmergencyStop(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "emergency-stop"), args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return teamUsage("emergency-stop")
	}
	return errors.New(emergencyStopRefused)
}

// teamRotateList prints the rotation list (team-rotate-list): each item
// version, by name where known here (else its id), its version, scope,
// why it is listed, the member (name and fingerprint, or its key id),
// when, and "re-versioned" once a newer version was written.
func teamRotateList(e *Env, args []string) error {
	fs := teamFlags(e, "rotate-list")
	all := fs.Bool("all", false, "also list the versions re-versioned since")
	released := fs.Bool("released", false, "list every version released in the last 90 days instead")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || *all && *released {
		return teamUsage("rotate-list")
	}
	a := map[string]string{}
	if len(pos) == 1 {
		a["scope"] = pos[0]
	}
	if *all {
		a["all"] = "true"
	}
	if *released {
		a["released"] = "true"
	}
	var l []agent.RotateFlagInfo
	if _, err := teamDo(e, "team-rotate-list", a, nil, &l); err != nil {
		return err
	}
	if len(l) == 0 {
		if *released {
			fmt.Fprintln(e.Stdout, "No version was released in the last 90 days.")
		} else {
			fmt.Fprintln(e.Stdout, "Nothing to re-version.")
		}
		return nil
	}
	tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ITEM\tV\tSCOPE\tREASON\tMEMBER\tFINGERPRINT\tTIME\tSTATE")
	for _, f := range l {
		item := f.Name
		if item == "" {
			item = f.Item
		}
		member, fp := f.Member, f.Fingerprint
		if member == "" {
			member, fp = "key "+f.MemberID, "(not a member this vault knows)"
		}
		state := ""
		if f.Resolved {
			state = fmt.Sprintf("re-versioned (v%d)", f.Current)
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", clean(item), f.V, clean(f.Scope), clean(f.Reason), clean(member), clean(fp),
			time.Unix(f.Time, 0).UTC().Format(time.RFC3339), state)
	}
	return tw.Flush()
}

// ---- signed audit reports (Task 11) ----

func teamReport(e *Env, args []string) error {
	fs := teamFlags(e, "report")
	item := fs.String("item", "", "report on this team `item` (SCOPE/NAME, or its id)")
	member := fs.String("member", "", "report on this `member` (a name, or a key id)")
	scope := fs.String("scope", "", "report on this `scope`")
	since := fs.String("since", "", "only the records of the last `DUR` (like 30d or 12h)")
	out := fs.String("out", "", "write the report to this new `file` (readable only by you)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	set := 0
	for _, v := range []string{*item, *member, *scope} {
		if v != "" {
			set++
		}
	}
	if len(pos) > 0 || set != 1 || *out == "" {
		return teamUsage("report")
	}
	a := map[string]string{}
	if *since != "" {
		d, err := teamDuration(*since)
		if err != nil || d < time.Second {
			return usagef("--since wants a positive duration like 30d, 12h or 90m, got %q", *since)
		}
		a["since"] = strconv.FormatInt(int64(d/time.Second), 10)
	}
	c, err := teamConnect(e)
	if err != nil {
		return err
	}
	defer c.Close()
	switch {
	case *item != "":
		if !validRef(*item) {
			return usagef("--item wants SCOPE/NAME or an item id, got %q", clean(*item))
		}
		it, _, err := resolveItem(c, *item)
		if err != nil {
			return err
		}
		a["by"], a["ref"] = "item", it.ID
	case *member != "":
		a["by"], a["ref"] = "member", *member
	default:
		a["by"], a["ref"] = "scope", *scope
	}
	// The file is made new (refusing an existing one) before the report.
	f, err := store.CreatePrivate(*out)
	if err != nil {
		if _, serr := os.Lstat(*out); serr == nil {
			return fmt.Errorf("%s exists: refusing to overwrite it (give a new file)", *out)
		}
		return fmt.Errorf("cannot create %s: %w", *out, err)
	}
	var rep []byte
	if _, err := c.Team("team-report", a, nil, &rep); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	_, err = f.Write(rep)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return fmt.Errorf("cannot write the report to %s: %w", *out, err)
	}
	n, alerts, size := agent.ReportCounts(rep)
	fmt.Fprintf(e.Stdout, "%d records, head size %d, signed by you: %s (readable only by you).\n", n, size, *out)
	if alerts > 0 {
		fmt.Fprintf(e.Stdout, "It also holds %d alerts about members, each proven in its batch's chain record.\n", alerts)
	}
	return nil
}

func teamReportVerify(e *Env, args []string) error {
	pos, err := parse(teamFlags(e, "report verify"), args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return teamUsage("report verify")
	}
	f, err := os.Open(pos[0])
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, agent.MaxReportSize+1))
	f.Close()
	if err != nil {
		return err
	}
	if len(b) > agent.MaxReportSize {
		return fmt.Errorf("%s is larger than the %d bytes this version can verify (make a narrower report, with --since)", pos[0], agent.MaxReportSize)
	}
	var info agent.ReportInfo
	if _, err := teamDo(e, "team-report-verify", nil, b, &info); err != nil {
		return err
	}
	fmt.Fprintf(e.Stdout, "Report signed by %s (key %s) on %s, at log size %d (chain size %d): %d records, each proven in the chain, "+
		"on %d pages each signed by the server (the server's selection: completeness not proven).\n",
		clean(info.Signer), clean(info.SignerID), time.Unix(info.Made, 0).Local().Format(time.RFC3339), info.LogSize, info.ChainSize,
		len(info.Records), info.Pages)
	if len(info.Records) > 0 {
		tw := tabwriter.NewWriter(e.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "TIME\tKIND\tACTOR\tSCOPE\tITEM\tV\tGRANT")
		for _, r := range info.Records {
			item := r.Item
			if item == "" {
				item = r.ItemID
			}
			v := ""
			if r.V != 0 {
				v = strconv.FormatUint(r.V, 10)
			}
			actor := r.Actor
			if r.Subject != "" {
				actor += " -> " + r.Subject
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", time.Unix(r.Time, 0).Local().Format(time.RFC3339), clean(r.Kind),
				clean(dash(actor)), clean(dash(r.Scope)), clean(dash(item)), dash(v), clean(dash(r.Grant)))
		}
		tw.Flush()
	}
	if len(info.Capped) > 0 {
		fmt.Fprintln(e.Stdout, "Past the per-version caps (events indexed by member only; the server's count, the first event proven):")
		for _, c := range info.Capped {
			fmt.Fprintf(e.Stdout, "  %s v%d: %d further events, in the by-member report (first: chain record %d)\n",
				clean(dash(c.Member)), c.V, c.K, c.Index)
		}
	}
	if len(info.Alerts) > 0 {
		fmt.Fprintln(e.Stdout, "Alerts about members, each proven in its batch's chain record (a lost or changed batch is the server's word):")
		for _, a := range info.Alerts {
			switch {
			case a.Gap != "":
				fmt.Fprintf(e.Stdout, "  batch %d: %s (its alerts cannot be shown)\n", a.Batch, clean(a.Gap))
			case a.Overflow != "":
				fmt.Fprintf(e.Stdout, "  batch %d: %s\n", a.Batch, clean(a.Overflow))
			default:
				fmt.Fprintf(e.Stdout, "  %s  %s  about %s  scope %s  item %s  %s\n", time.Unix(a.Time, 0).Local().Format(time.RFC3339),
					clean(a.Rule), clean(dash(a.Subject)), clean(dash(a.Scope)), clean(dash(a.ItemID)), clean(a.Note))
			}
		}
	}
	return nil
}

// dash is s, or "-" when empty.
func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
