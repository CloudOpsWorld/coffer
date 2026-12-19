package agent

// The team module (spec §6.4, §9, §10.7-§18): the agent side of team
// sharing, over package internal/team/client.
//
// Lock safety. No network I/O ever runs under s.mu. An operation takes a
// snapshot under s.mu (the session, the vault, closes), releases it, asks
// for presence, does its network calls, then re-takes s.mu and commits
// only if no lock happened since (closes unchanged and the same session):
// otherwise ErrLocked. The member's team secrets (identity keys, knock
// key, cached a and sealed W) live in the client's Keys and Cache, whose
// Wipe is registered in the wipe set (parkFuncs) for the whole session:
// every lock, with or without s.mu, zeroes them at once, CPU only, and
// cancels the client's calls in flight (their connections are closed), so
// an interrupted operation returns ErrLocked. Decrypted team content is
// parked while the operation audits it, and returned only through
// Response.Secret. Grant expiry is by the wall clock (Round(0)).
//
// Internal vault items (R5): the identity item and one item per held
// grant are written by the operations that passed their own prompt (or by
// a sync, which changes no user item), audited by that operation's event;
// public item ops never reach them (N3, getUser).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/team/chain"
	"coffer/internal/team/client"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/team/teamlog"
	"coffer/internal/team/wire"
	"coffer/internal/vault"
)

// DefaultTeamSyncInterval is how often an unlocked agent syncs its team.
const DefaultTeamSyncInterval = 15 * time.Minute

// Internal item names.
const (
	teamIdentityName = "coffer.team-identity"
	teamGrantPrefix  = "coffer.team-grant."
)

// Errors of the team ops (wire codes, see codes).
var (
	errNoTeam      = fmt.Errorf("%w: no team in this vault (team-found-start or team-join first)", ErrNotFound)
	errFoundingDue = errors.New("team founding not finished (team-found-finish)")
)

// teamSession is the team state of the unlocked vault.
type teamSession struct {
	c      *client.Client
	itemID string        // the identity item it was loaded from
	parked *parked       // c.Wipe, registered for the session
	stop   chan struct{} // ends the background sync
	// s.mu: the vault ids of the grant items and whether each holds the
	// cached parts.
	grantItems map[[16]byte]string
	grantParts map[[16]byte]bool
	// undecodable is the vault ids of grant items loadGrant dropped (an
	// older format, P2-1): the next persist deletes them.
	undecodable []string
	lastErr     string // last sync failure (status)
	lastSync    time.Time
	alarms      []client.Alarm
	// stuck is the stuck tiers (stuckLines) of the last sync's result,
	// as last audited: a change is audited once (P2-19).
	stuck []string
	// rerequest says which grants a stricter policy dropped since the
	// unlock (SyncResult.Rerequest): their members must request again.
	rerequest []string
	// receiptsMissing counts the receipts reported missing since the
	// unlock (SyncResult.Missing, each audited once).
	receiptsMissing int
	// receiptsLost is why the persisted receipts could not be read at the
	// load ("" if they could): audited at the first persist, before it
	// writes the field again.
	receiptsLost string
	// rulesSeen (s.mu) is the newest alert thresholds setting this member
	// verified (its signed body; nil: none), kept in the identity item
	// (alertRulesSeenField): the high-water mark a served setting must not
	// fall below (T6-1).
	rulesSeen []byte
	// rulesAudited (s.mu) is the kind of the last rollback a sync
	// audited (rulesRollback): a sync audits one only when its kind
	// changes, so a server varying its claim within a kind writes one
	// audit (T6 M2); "" once a sync sees none.
	rulesAudited string
	// persisted is a digest of the identity item's mutable fields as last
	// written, and changed whether the vault needs saving after the last
	// persist (B10): it wrote something, or an earlier write is not saved
	// yet (unsaved, cleared only by a successful teamSaveLocked), so a
	// failed save is retried and never followed by an Ack (R27).
	persisted [32]byte
	changed   bool
	unsaved   bool
}

// teamSaveLocked saves the vault if the session's writes need it. s.mu
// held.
func teamSaveLocked(v *vault.Vault, ts *teamSession) error {
	if !ts.changed && !ts.unsaved {
		return nil
	}
	if err := saveVault(v); err != nil {
		return err
	}
	ts.changed, ts.unsaved = false, false
	return nil
}

func (s *Server) teamInterval() time.Duration {
	if s.TeamSyncInterval == 0 {
		return DefaultTeamSyncInterval
	}
	return s.TeamSyncInterval
}

func (s *Server) teamClock() func() time.Time {
	if s.teamNow != nil {
		return s.teamNow
	}
	return wallNow
}

// ---- session ----

// teamItem returns the identity item, if any. s.mu held.
func teamItem(v *vault.Vault) (vault.Item, bool) {
	it, err := v.Get(teamIdentityName)
	return it, err == nil && it.Type == vault.TypeTeamIdentity
}

// errIdentityChanged: a commit found another team identity than the one
// its op began with (a team-reset, then a new identity); it writes nothing.
var errIdentityChanged = fmt.Errorf("%w: the team identity changed during the operation", ErrConflict)

// sameIdentity reports whether it is the identity item itemID and holds
// the signing key of pub. s.mu held.
func sameIdentity(v *vault.Vault, it vault.Item, itemID string, pub ed25519.PublicKey) bool {
	if it.ID != itemID {
		return false
	}
	sign := unb64(reveal(v, it, "sign-key"))
	defer secmem.Wipe(sign)
	return len(sign) == ed25519.PrivateKeySize && bytes.Equal(ed25519.PrivateKey(sign).Public().(ed25519.PublicKey), pub)
}

// reveal returns an internal item's field (nil if absent). The caller
// wipes it.
func reveal(v *vault.Vault, it vault.Item, field string) []byte {
	f, ok := it.Field(field)
	if !ok {
		return nil
	}
	if f.Level == vault.LevelPlain {
		return bytes.Clone(f.Value)
	}
	b, err := v.RevealField(it.ID, field)
	if err != nil {
		return nil
	}
	return b
}

func b64(b []byte) []byte { return []byte(client.B64.EncodeToString(b)) }

// unb64 decodes a base64 field value and wipes the text.
func unb64(t []byte) []byte {
	defer secmem.Wipe(t)
	out := make([]byte, client.B64.DecodedLen(len(t)))
	n, err := client.B64.Decode(out, t)
	if err != nil {
		secmem.Wipe(out)
		return nil
	}
	return out[:n]
}

// loadTeamLocked builds the session from the vault's items (CPU only: the
// vault is in memory). s.mu held.
func (s *Server) loadTeamLocked() (*teamSession, error) {
	if s.team != nil {
		return s.team, nil
	}
	v := s.v
	it, ok := teamItem(v)
	if !ok {
		return nil, errNoTeam
	}
	if _, ok := it.Field("founding"); ok {
		return nil, errFoundingDue // until team-found-finish clears it
	}
	var teamID [16]byte
	tid, err := hex.DecodeString(string(reveal(v, it, "team-id")))
	if err != nil || len(tid) != 16 {
		return nil, errors.New("team: identity item damaged (team-id)")
	}
	copy(teamID[:], tid)
	sign := unb64(reveal(v, it, "sign-key"))
	seed := unb64(reveal(v, it, "enc-seed"))
	if len(sign) != ed25519.PrivateKeySize || len(seed) == 0 {
		secmem.Wipe(sign)
		secmem.Wipe(seed)
		return nil, errors.New("team: identity item damaged (keys)")
	}
	id := &identity.Identity{TeamID: teamID, Sign: sign, EncSeed: seed}
	knock := unb64(reveal(v, it, "knock-key"))
	created, _ := strconv.ParseInt(string(reveal(v, it, "knock-created")), 10, 64)
	keys := client.NewKeys(id, knock, created)
	cache := client.NewCache()
	ts := &teamSession{itemID: it.ID, grantItems: map[[16]byte]string{}, grantParts: map[[16]byte]bool{}, stop: make(chan struct{})}
	// Register the wipe at once: from here every secret is reachable by a
	// lock.
	ts.parked = s.wipe.parkFuncs(keys.Wipe, cache.Wipe)
	var cfg client.Config
	cfg.TeamID, cfg.Keys, cfg.Cache = teamID, keys, cache
	cfg.Addr = string(reveal(v, it, "server"))
	cfg.Node = ed25519.PublicKey(unb64(reveal(v, it, "node-key")))
	if g := unb64(reveal(v, it, "genesis")); len(g) == 32 {
		copy(cfg.Genesis[:], g)
	}
	if cfg.Genesis == ([32]byte{}) || teamID == ([16]byte{}) {
		// Never learn the team on first use: the genesis is pinned at
		// founding or by the invite code.
		s.wipe.unpark(ts.parked)
		keys.Wipe()
		cache.Wipe()
		return nil, errors.New("team: identity item has no pinned genesis")
	}
	if a := unb64(reveal(v, it, "anchor")); a != nil {
		cfg.Anchor, _ = client.UnmarshalAnchor(a)
	}
	if in := reveal(v, it, "inbox"); in != nil {
		cfg.Inbox, _ = client.UnmarshalInbox(in)
		secmem.Wipe(in)
	}
	if al := reveal(v, it, "alerts"); al != nil {
		cfg.Inbox.Alerts, _ = client.UnmarshalAlerts(al)
		secmem.Wipe(al)
	}
	if nb := reveal(v, it, "names"); nb != nil {
		cfg.Names, _ = client.UnmarshalNames(nb)
		secmem.Wipe(nb)
	}
	// The high-water mark of the alert thresholds: one of this team's
	// that does not decode is dropped (the next one verified replaces it).
	if b := reveal(v, it, alertRulesSeenField); b != nil {
		if set, err := proto.UnmarshalSetting(b); err == nil && set.Kind == proto.SettingAlertRules && set.TeamID == teamID {
			ts.rulesSeen = bytes.Clone(b)
		}
		secmem.Wipe(b)
	}
	// The chain records of this member's actions still to check (P6-6);
	// undecodable ones are dropped (nothing to check them against), which
	// the first persist audits (receiptsLost).
	rb := reveal(v, it, "receipts")
	receipts, rerr := client.DecodeReceipts(rb)
	secmem.Wipe(rb)
	if rerr != nil {
		ts.receiptsLost = rerr.Error()
	}
	for _, gi := range v.Items() {
		if gi.Type != vault.TypeTeamGrant {
			continue
		}
		g, parts := loadGrant(v, gi)
		if g == nil {
			ts.undecodable = append(ts.undecodable, gi.ID)
			continue
		}
		ts.grantItems[g.GrantID] = gi.ID
		ts.grantParts[g.GrantID] = parts
		cache.Put(*g)
	}
	cfg.Now, cfg.Dial = s.teamClock(), s.teamDial
	cfg.Audit = func(e client.Event) { s.teamAuditAsync(e) }
	c, err := client.New(cfg)
	if err != nil {
		s.wipe.unpark(ts.parked)
		keys.Wipe()
		cache.Wipe()
		return nil, err
	}
	c.SetReceipts(receipts)
	// The registration now wipes through the client (which also cancels
	// its calls in flight).
	s.wipe.unpark(ts.parked)
	ts.c = c
	ts.parked = s.wipe.parkFuncs(c.Wipe)
	s.team = ts
	if iv := s.teamInterval(); iv > 0 {
		go s.teamLoop(ts, iv)
	}
	return ts, nil
}

// encodeGrantList is a grant item's list field (its approvals or their
// envelope lists): U8 count ‖ (U32 len ‖ bytes) per element.
func encodeGrantList(l [][]byte) []byte {
	var e wire.Enc
	e.U8(uint8(len(l)))
	for _, b := range l {
		e.Bytes(b)
	}
	return e.Out()
}

// decodeGrantList strictly decodes encodeGrantList output: 1 to
// items.MaxShares elements of at most max bytes each, no trailing bytes.
func decodeGrantList(b []byte, max int) ([][]byte, bool) {
	d := wire.NewDec(b, 1+items.MaxShares*(4+max))
	n := int(d.U8())
	if n == 0 || n > items.MaxShares {
		return nil, false
	}
	out := make([][]byte, 0, n)
	for range n {
		out = append(out, d.Bytes(max))
	}
	if d.Done() != nil {
		return nil, false
	}
	return out, true
}

// myEnvelopesSize caps one element of a grant item's envelope list: this
// member's own envelope of one approval's reason (items.EnvelopeFor), an
// items.EncodeEnvelopes list of at most one envelope.
const myEnvelopesSize = 4 + 32 + 4 + items.EnvelopeBoxSize

// loadGrant reads one grant item: its "approval" field holds the
// encodeGrantList of the signed approvals, and its "envelopes" field the
// parallel list of envelope lists. An item it cannot decode (a plan-1
// item with one signed approval in "approval", say, or one whose approvals
// predate the group fields, P3-2) is dropped (P2-1). A group grant's Group
// is its approvals' (every one must name the same group).
func loadGrant(v *vault.Vault, gi vault.Item) (*client.Grant, bool) {
	ab := unb64(reveal(v, gi, "approval"))
	eb := unb64(reveal(v, gi, "envelopes"))
	vb := reveal(v, gi, "version")
	defer secmem.Wipe(ab)
	defer secmem.Wipe(eb)
	drop := func() (*client.Grant, bool) {
		secmem.Wipe(vb)
		return nil, false
	}
	if ab == nil || eb == nil || vb == nil {
		return drop()
	}
	apps, ok := decodeGrantList(ab, items.MaxSignedApproval)
	if !ok {
		return drop()
	}
	envs, ok := decodeGrantList(eb, myEnvelopesSize)
	if !ok || len(envs) != len(apps) {
		return drop()
	}
	var g *client.Grant
	for _, b := range apps {
		sa, err := wire.UnmarshalSigned(b)
		if err != nil || sa.Domain != items.DomainApproval {
			return drop()
		}
		app, err := items.UnmarshalApproval(sa.Body)
		if err != nil {
			return drop()
		}
		if g == nil {
			g = &client.Grant{GrantID: app.GrantID, ItemID: app.ItemID, V: app.V, Scope: app.Scope, Tier: uint8(app.Tier),
				Rights: app.Rights, Uses: app.Uses, Group: app.Group, NotAfter: app.NotAfter, Approvals: apps, Envelopes: envs, Version: vb}
			continue
		}
		if app.GrantID != g.GrantID || app.Group != g.Group {
			return drop()
		}
		g.NotAfter = min(g.NotAfter, app.NotAfter)
	}
	// unb64 of an absent field is empty, not nil: a grant stored without
	// its parts has none (else an unlimited grant not yet used would open
	// with empty parts after a reload).
	a := unb64(reveal(v, gi, "a"))
	w := unb64(reveal(v, gi, "sealed-w"))
	if len(a) > 0 && len(w) > 0 {
		g.A, g.SealedW = a, w
		return g, true
	}
	secmem.Wipe(a)
	secmem.Wipe(w)
	return g, false
}

// dropTeamLocked ends the session (after the wipe that zeroed it). s.mu.
func (s *Server) dropTeamLocked() {
	ts := s.team
	if ts == nil {
		return
	}
	s.team = nil
	if ts.c != nil {
		ts.c.Wipe()
	}
	close(ts.stop)
	s.wipe.unpark(ts.parked)
}

// teamAtUnlockLocked loads the team (if the vault has one) and syncs it in
// the background. s.mu held.
func (s *Server) teamAtUnlockLocked() {
	ts, err := s.loadTeamLocked()
	if err != nil || s.teamInterval() < 0 {
		return
	}
	go s.teamTick(ts)
}

// teamTick is one background round: a sync, then, if it succeeded, this
// member's re-share jobs (P2-16), then its group key jobs (P3-14).
func (s *Server) teamTick(ts *teamSession) {
	if _, err := s.teamSyncNow(context.Background(), ts, nil); err == nil {
		s.teamReshare(ts)
		s.teamGroupJobs(ts)
	}
}

// teamLoop syncs (and runs the re-share jobs) every iv while the session
// lives.
func (s *Server) teamLoop(ts *teamSession, iv time.Duration) {
	t := time.NewTicker(iv)
	defer t.Stop()
	exp := time.NewTicker(teamExpireTick)
	defer exp.Stop()
	for {
		select {
		case <-ts.stop:
			return
		case <-t.C:
			s.teamTick(ts)
		case <-exp.C:
			s.teamExpire(ts)
		}
	}
}

// teamExpireTick is how often expired grant items are deleted between
// syncs (by the wall clock; CPU and local disk only).
const teamExpireTick = 30 * time.Second

// teamExpire deletes the items of grants past NotAfter.
func (s *Server) teamExpire(ts *teamSession) {
	s.lockMu()
	defer s.mu.Unlock()
	if s.team != ts || s.v == nil {
		return
	}
	if len(ts.c.ExpireGrants()) == 0 {
		return
	}
	if err := s.teamPersistLocked(s.v, ts); err == nil {
		_ = teamSaveLocked(s.v, ts)
	}
}

// teamAuditAsync records a client-side refusal (a forged head, a bad
// alarm). Called by the client without its locks; it waits for s.mu.
func (s *Server) teamAuditAsync(ce client.Event) {
	e := event(audit.KindTeamSync, nil)
	switch ce.Kind {
	case "team-alarm":
		e.Kind = audit.KindTeamAlarm
	case "team-alert":
		e.Kind = audit.KindTeamAlert
	case "team-reshare":
		e.Kind = audit.KindTeamReshare
	case "team-group-key":
		e.Kind = audit.KindTeamGroupKey
	}
	e.Decision, e.Method = ce.Decision, hw.CleanText(ce.Detail)
	s.lockMu()
	defer s.mu.Unlock()
	s.auditBestEffort(e)
}

// ---- operation frame ----

// teamBegin is an op's first s.mu section: the vault unlocked and the team
// loaded. It returns the session, the vault and closes for teamCommit.
func (s *Server) teamBegin(r policy.Requester, q *Request) (*teamSession, *vault.Vault, uint64, error) {
	s.lockMu()
	defer s.mu.Unlock()
	s.expireIdleLocked()
	// closes is read first: a lock that wipes without s.mu (wipeOutside)
	// between here and the commit then always shows (B4).
	closes := s.closes.Load()
	if s.v == nil || s.v.Wiped() {
		s.deniedLocked(r, q)
		return nil, nil, 0, ErrLocked
	}
	s.touchLocked()
	ts, err := s.loadTeamLocked()
	if err != nil {
		return nil, nil, 0, err
	}
	return ts, s.v, closes, nil
}

// teamCommit re-takes s.mu and runs fn if no lock happened since closes
// and ts is still the session (else ErrLocked).
func (s *Server) teamCommit(ts *teamSession, closes uint64, fn func(v *vault.Vault) error) error {
	s.lockMu()
	defer s.mu.Unlock()
	if s.v == nil || s.closes.Load() != closes || s.team != ts {
		return ErrLocked
	}
	return fn(s.v)
}

// PromptPreview is the Data of team-preview: what a team op's presence
// prompt will confirm, in full (the OS prompt shows only the first
// hw.PromptReasonMax characters of Reason), with the details the op signs
// that the reason does not spell out, and Digest, the SHA-256 of all of
// it. The CLI prints it before it sends the op with Args "shown" set to
// Digest; teamConfirm then refuses, before any prompt, if what it would
// confirm is not exactly what was shown.
type PromptPreview struct {
	Item    string   `json:"item"`
	Reason  string   `json:"reason"`
	Details []string `json:"details,omitempty"`
	Digest  string   `json:"digest"`
}

// previewOps are the team ops team-preview runs: each raises its presence
// prompt before it changes anything (it reads and syncs only), so run in
// preview it stops there and has done nothing a second run repeats.
var previewOps = map[string]bool{
	"team-found-start": true, "team-found-join": true, "team-found-finish": true, "team-invite": true,
	"team-invite-cancel": true, "team-join": true, "team-reset": true, "team-admit": true, "team-propose": true,
	"team-cosign": true, "team-approve": true, "team-revoke": true, "team-put": true, "team-get": true, "team-copy": true,
	"team-alert-rules-set": true, "team-decoy-set": true,
}

type (
	previewKey struct{} // ctx: this run is a team-preview
	shownKey   struct{} // ctx: the Digest the CLI showed (Args "shown")
)

// previewError ends a team-preview run at its prompt: teamRefuse and
// preRefuse answer it with its preview (no audit record).
type previewError struct{ p PromptPreview }

func (e *previewError) Error() string { return "agent: preview only; nothing was confirmed or done" }

// previewResponse answers a previewError, if err is one.
func previewResponse(err error) (Response, bool) {
	var pe *previewError
	if errors.As(err, &pe) {
		return okData(pe.p), true
	}
	return Response{}, false
}

// promptPreview is the preview of a prompt, and its digest over every
// part, each length-prefixed. Each part is cleaned as a prompt is (control,
// format and bidi characters, newlines included, become '?', so no text
// can draw a line of its own) but never cut: the prompt's 256-rune cap is
// not applied (hw.CleanFull), so the preview, and what its digest binds,
// is the whole text. Callers put each value a confirmer must check on a
// line of its own, before chosen text (names, reasons: quoted with %q).
func promptPreview(item, reason string, details []string) PromptPreview {
	out := PromptPreview{Item: hw.CleanFull(item), Reason: hw.CleanFull(reason)}
	h := sha256.New()
	put := func(s string) { fmt.Fprintf(h, "%d:%s\n", len(s), s) }
	put(out.Item)
	put(out.Reason)
	for _, d := range details {
		d = hw.CleanFull(d)
		out.Details = append(out.Details, d)
		put(d)
	}
	out.Digest = hex.EncodeToString(h.Sum(nil))
	return out
}

// itemNameLine names an item for a preview (its name is chosen text).
func itemNameLine(ts *teamSession, id [16]byte) string {
	if n := ts.c.Names()[id]; n != "" {
		return fmt.Sprintf("item name: %q", n)
	}
	return "item name: (not known here)"
}

// prefixed is each of l after prefix.
func prefixed(prefix string, l []string) []string {
	out := make([]string, len(l))
	for i, v := range l {
		out[i] = prefix + v
	}
	return out
}

// opTeamPreview (Arg op, and that op's args and secret) runs a previewOps
// op up to its presence prompt and answers the prompt's PromptPreview:
// no prompt, nothing signed, sent or stored. An op refused before its
// prompt answers that refusal.
func (s *Server) opTeamPreview(ctx context.Context, r policy.Requester, q *Request) Response {
	name := q.Args["op"]
	op, ok := s.teamOps()[name]
	if !ok || !previewOps[name] {
		return fail(badRequest("op: a team op with a presence prompt"))
	}
	q2 := *q
	q2.Op, q2.Args = name, maps.Clone(q.Args)
	delete(q2.Args, "op")
	delete(q2.Args, "shown")
	resp := op(context.WithValue(ctx, previewKey{}, true), r, &q2)
	if resp.OK {
		var p PromptPreview
		if json.Unmarshal(resp.Data, &p) != nil || p.Digest == "" {
			return fail(fmt.Errorf("agent: %s answered without reaching its prompt", name))
		}
	}
	return resp
}

// teamConfirm asks for presence (s.mu not held). details are what the op
// signs beyond the reason (team-preview shows them). In a team-preview run
// it answers the preview instead (previewError); with a shown digest that
// is not this prompt's it refuses (ErrConflict), both before any prompt.
func (s *Server) teamConfirm(ctx context.Context, v *vault.Vault, r policy.Requester, item, reason string, details ...string) error {
	pv := promptPreview(item, reason, details)
	if ctx.Value(previewKey{}) != nil {
		return &previewError{pv}
	}
	if want, _ := ctx.Value(shownKey{}).(string); want != "" && want != pv.Digest {
		return ErrConflict // a wire code, without detail: the CLI says what moved
	}
	err := s.Presence.Confirm(s.presenceCtx(ctx, v), hw.SanitizePrompt(hw.Prompt{
		Item: item, Requester: hw.RequesterText(displayExe(r), r.Chain, hw.PromptRequesterMax), Reason: reason}, policy.Clean))
	var le *hw.LockoutError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &le):
		return err
	case errors.Is(err, hw.ErrUnavailable):
		if ctx.Err() == nil {
			presenceUnavailable(err)
		}
		return ErrPresenceUnavailable
	}
	return ErrDenied
}

// teamRefuse records a refused team op (best effort) unless locked.
func (s *Server) teamRefuse(ts *teamSession, closes uint64, r policy.Requester, kind, item, itemID string, err error) Response {
	if resp, ok := previewResponse(err); ok {
		return resp
	}
	if !errors.Is(err, ErrLocked) && !errors.Is(err, client.ErrLocked) {
		_ = s.teamCommit(ts, closes, func(*vault.Vault) error {
			e := event(audit.KindDenied, &r)
			e.Item, e.ItemID, e.Method, e.Decision = item, itemID, kind, teamDecision(err)
			e.Method += ": " + hw.CleanText(err.Error())
			s.auditBestEffort(e)
			return nil
		})
	}
	return teamFail(err)
}

// preRefuse records a refused pre-session team op (found-*, join) unless
// a lock interrupted it (B8).
func (s *Server) preRefuse(r policy.Requester, op, item string, err error) Response {
	if resp, ok := previewResponse(err); ok {
		return resp
	}
	if !errors.Is(err, ErrLocked) {
		s.lockMu()
		if s.v != nil {
			e := event(audit.KindDenied, &r)
			e.Item, e.Method, e.Decision = item, op+": "+hw.CleanText(err.Error()), teamDecision(err)
			s.auditBestEffort(e)
		}
		s.mu.Unlock()
	}
	return teamFail(err)
}

func teamDecision(err error) string {
	switch {
	case errors.Is(err, ErrDenied):
		return "denied"
	case errors.Is(err, ErrPresenceUnavailable):
		return "unavailable"
	case errors.Is(err, client.ErrSelfApproval):
		return "self-approval"
	case errors.Is(err, client.ErrSameAdmin):
		return "same-admin"
	case errors.Is(err, client.ErrExpired):
		return "expired"
	case errors.Is(err, client.ErrConflict):
		return "conflict"
	}
	return "refused"
}

// teamDetail names the kind of a team refusal in the ErrTeam detail
// (B11), ahead of the client's text.
func teamDetail(err error) string {
	switch {
	case errors.Is(err, client.ErrHead), errors.Is(err, client.ErrNoHead):
		return "log refused"
	case errors.Is(err, client.ErrTLSRefused):
		return "access refused (TLS)"
	case errors.Is(err, client.ErrUnreachable):
		return "server unreachable"
	case errors.Is(err, client.ErrNotAdmin):
		return "not an admin"
	case errors.Is(err, client.ErrNotMember):
		return "not a member"
	case errors.Is(err, client.ErrStale):
		return "log moved"
	case errors.Is(err, errFoundingDue):
		return "founding unfinished"
	case errors.Is(err, client.ErrStuck):
		return "tier stuck"
	case errors.Is(err, client.ErrDuplicateApprover):
		return "approved already"
	case errors.Is(err, client.ErrMismatch):
		return "terms differ"
	case errors.Is(err, client.ErrEpochChanged):
		return "shares re-split, retry"
	case errors.Is(err, client.ErrPending):
		return "too few approvals"
	case errors.Is(err, client.ErrSharesCorrupt):
		return "shares corrupt"
	case errors.Is(err, client.ErrGroupChanged):
		return "group changed, retry"
	case errors.Is(err, client.ErrGroupKeyPending):
		return "group key pending"
	case errors.Is(err, items.ErrApproverInGroup):
		return "approver in the group"
	case errors.Is(err, items.ErrGroupNoApprovers):
		return "too few admins outside the group"
	case errors.Is(err, items.ErrNotInGroup):
		return "not in the group"
	}
	return "refused"
}

// teamFail maps a team error to a wire error.
func teamFail(err error) Response {
	clean := func(e error) string { return hw.CleanText(e.Error()) }
	switch {
	case err == nil:
		return Response{OK: true}
	case errors.Is(err, client.ErrLocked), errors.Is(err, ErrLocked):
		return fail(ErrLocked)
	case errors.Is(err, client.ErrSelfApproval):
		return fail(ErrSelfApproval)
	case errors.Is(err, client.ErrSameAdmin):
		return fail(ErrSameAdmin)
	case errors.Is(err, client.ErrConflict):
		return fail(ErrConflict)
	case errors.Is(err, client.ErrExpired):
		return Response{Err: ErrExpired.Error() + ": " + clean(err)}
	case errors.Is(err, client.ErrNoGrant), errors.Is(err, client.ErrRevoked), errors.Is(err, client.ErrExhausted):
		return Response{Err: ErrNoGrant.Error() + ": " + clean(err)}
	case errors.Is(err, client.ErrNotFound):
		return Response{Err: ErrNotFound.Error() + ": " + clean(err)}
	case errors.Is(err, client.ErrHead), errors.Is(err, client.ErrTLSRefused), errors.Is(err, client.ErrUnreachable),
		errors.Is(err, client.ErrRefused), errors.Is(err, client.ErrNotAdmin), errors.Is(err, client.ErrStale),
		errors.Is(err, client.ErrNoHead), errors.Is(err, client.ErrNotMember), errors.Is(err, errFoundingDue),
		errors.Is(err, client.ErrStuck), errors.Is(err, client.ErrDuplicateApprover), errors.Is(err, client.ErrMismatch),
		errors.Is(err, client.ErrEpochChanged), errors.Is(err, client.ErrPending), errors.Is(err, client.ErrSharesCorrupt),
		errors.Is(err, client.ErrGroupChanged), errors.Is(err, client.ErrGroupKeyPending), errors.Is(err, items.ErrApproverInGroup),
		errors.Is(err, items.ErrGroupNoApprovers), errors.Is(err, items.ErrNotInGroup):
		return Response{Err: ErrTeam.Error() + ": " + teamDetail(err) + ": " + strings.TrimPrefix(clean(err), "team: ")}
	}
	return fail(err)
}

// ---- persistence (s.mu held) ----

// putInternal writes an internal item: the template fields set in vals,
// plus those the current item has and clear does not name (kept).
func putInternal(v *vault.Vault, cur *vault.Item, name string, typ vault.ItemType, vals map[string][]byte, clear ...string) error {
	ti, _ := vault.TypeOf(typ)
	have := map[string]bool{}
	it := vault.Item{Name: name, Type: typ, Policy: vault.Policy{Mode: vault.PolicyConfirm}}
	if cur != nil {
		it.ID, it.Policy = cur.ID, cur.Policy
		for _, f := range cur.Fields {
			have[f.Name] = true
		}
	}
	for _, t := range ti.Fields {
		_, set := vals[t.Name]
		if slices.Contains(clear, t.Name) || !set && !have[t.Name] {
			continue
		}
		f := vault.Field{Name: t.Name, Kind: t.Kind, Level: t.Level}
		if t.Kind == vault.KindFile {
			f.FileName = t.Name + ".bin"
		}
		it.Fields = append(it.Fields, f)
	}
	return v.Put(it, vals)
}

// teamPersistLocked writes what the session changed: the identity item's
// anchor, inbox, names and knock key, and the grant items (new, with or
// without cached parts, and removed, and those of an older format that
// loadGrant dropped). s.mu held; no file I/O (the caller
// saves, or appendKeyed does). A write that fails does not stop the
// others: every grant and every removal is still attempted, a failed one
// is retried at the next persist, and the failures are returned together.
// Only a missing or changed identity item stops it before any write.
//
// It first audits what the anchor it writes moves past (auditPendingLocked):
// a failed audit stops it before any write, so the vault keeps the older
// anchor and the next unlock replays (and audits) those entries again.
func (s *Server) teamPersistLocked(v *vault.Vault, ts *teamSession) error {
	cur, ok := teamItem(v)
	if !ok {
		return errNoTeam
	}
	c := ts.c
	if !sameIdentity(v, cur, ts.itemID, c.Keys().Public().Sign) {
		return errIdentityChanged
	}
	// The anchor is read before the audit: a refresh landing in between
	// (it runs without s.mu) adds changes this write is not past yet.
	anchor := c.Anchor()
	if err := s.auditPendingLocked(ts); err != nil {
		return err
	}
	defer func() {
		if ts.changed {
			ts.unsaved = true
		}
		ts.changed = ts.unsaved
	}()
	knock, created, err := c.Keys().Knock()
	if err != nil {
		return err
	}
	defer secmem.Wipe(knock)
	in := c.Inbox()
	inbox := in.Marshal()
	alerts := client.MarshalAlerts(in.Alerts)
	names := client.EncodeNames(c.Names())
	receipts := c.Receipts()
	defer secmem.Wipe(names)
	vals := map[string][]byte{
		"anchor":        b64(anchor.Marshal()),
		"knock-key":     b64(knock),
		"knock-created": []byte(strconv.FormatInt(created, 10)),
	}
	var clear []string
	if len(inbox) > 0 {
		vals["inbox"] = inbox
	}
	// The alerts have their own field: with the inbox's lists full they
	// would not fit its one (vault.MaxFileValue).
	if len(alerts) > 0 {
		vals["alerts"] = alerts
	} else if _, ok := cur.Field("alerts"); ok {
		clear = append(clear, "alerts")
	}
	if len(names) > 0 {
		vals["names"] = names
	}
	if len(ts.rulesSeen) > 0 {
		vals[alertRulesSeenField] = ts.rulesSeen
	}
	if len(receipts) > 0 {
		vals["receipts"] = client.EncodeReceipts(receipts)
	} else if _, ok := cur.Field("receipts"); ok {
		clear = append(clear, "receipts")
	}
	if anchor.Size == 0 {
		delete(vals, "anchor")
	}
	h := sha256.New()
	for _, k := range []string{"anchor", "knock-key", "knock-created", "inbox", "alerts", "names", "receipts", alertRulesSeenField} {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(strconv.Itoa(len(vals[k]))))
		h.Write(vals[k])
	}
	var digest [32]byte
	h.Sum(digest[:0])
	ts.changed = false
	// A join the log shows admitted is finished, even if the lock came
	// before team-join cleared its marker (R35).
	joined := false
	if _, ok := cur.Field("joining"); ok {
		if _, _, ok := c.Member(wire.KeyID(c.Keys().Public().Sign)); ok {
			clear, joined = append(clear, "joining"), true
		}
	}
	var errs []error
	if digest != ts.persisted || joined {
		if err := putInternal(v, &cur, teamIdentityName, vault.TypeTeamIdentity, vals, clear...); err != nil {
			errs = append(errs, fmt.Errorf("team identity: %w", err))
		} else {
			ts.persisted, ts.changed = digest, true
		}
	}
	secmem.Wipe(vals["knock-key"])
	held := map[[16]byte]bool{}
	for _, g := range c.Cache().List() {
		held[g.GrantID] = true
		cached := c.Cache().Cached(g.GrantID)
		itemID, exists := ts.grantItems[g.GrantID]
		if exists && cached == ts.grantParts[g.GrantID] {
			continue
		}
		name := teamGrantPrefix + hex.EncodeToString(g.GrantID[:])
		gv := map[string][]byte{
			"grant-id":  []byte(hex.EncodeToString(g.GrantID[:])),
			"item-id":   []byte(hex.EncodeToString(g.ItemID[:])),
			"not-after": []byte(time.Unix(g.NotAfter, 0).UTC().Format(time.RFC3339)),
			"approval":  b64(encodeGrantList(g.Approvals)),
			"envelopes": b64(encodeGrantList(parallel(g.Envelopes, len(g.Approvals)))),
			"version":   g.Version,
		}
		// A group grant's Group is carried by its approvals (each names
		// it, P3-6), which loadGrant reads it back from.
		var clr []string
		if cached {
			a, w := c.Cache().Parts(g.GrantID)
			gv["a"], gv["sealed-w"] = b64(a), b64(w)
			secmem.Wipe(a)
			secmem.Wipe(w)
		} else {
			clr = []string{"a", "sealed-w"}
		}
		var curG *vault.Item
		if exists {
			if gi, err := v.Get(itemID); err == nil {
				curG = &gi
			}
		}
		ts.changed = true
		err := putInternal(v, curG, name, vault.TypeTeamGrant, gv, clr...)
		secmem.Wipe(gv["a"])
		secmem.Wipe(gv["sealed-w"])
		secmem.Wipe(gv["approval"])
		secmem.Wipe(gv["envelopes"])
		if err != nil {
			errs = append(errs, fmt.Errorf("team grant %x: %w", g.GrantID, err))
			continue
		}
		gi, err := v.Get(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("team grant %x: %w", g.GrantID, err))
			continue
		}
		ts.grantItems[g.GrantID], ts.grantParts[g.GrantID] = gi.ID, cached
	}
	var left []string
	for _, itemID := range ts.undecodable {
		ts.changed = true
		if err := v.Delete(itemID); err != nil && !errors.Is(err, vault.ErrNotFound) {
			errs = append(errs, fmt.Errorf("team grant item %s: %w", itemID, err))
			left = append(left, itemID)
		}
	}
	ts.undecodable = left
	for gid, itemID := range ts.grantItems {
		if held[gid] {
			continue
		}
		ts.changed = true
		if err := v.Delete(itemID); err != nil && !errors.Is(err, vault.ErrNotFound) {
			errs = append(errs, fmt.Errorf("team grant %x: %w", gid, err))
			continue
		}
		delete(ts.grantItems, gid)
		delete(ts.grantParts, gid)
	}
	return errors.Join(errs...)
}

// teamSyncNow syncs, persists and acknowledges the mail (R27: only after
// the vault holds it). r is nil for the background sync, which does not
// count as activity.
func (s *Server) teamSyncNow(ctx context.Context, ts *teamSession, r *policy.Requester) (*client.SyncResult, error) {
	var last *client.SyncResult
	for range 8 { // a full mailbox is drained in rounds
		s.lockMu()
		if s.team != ts || s.v == nil {
			s.mu.Unlock()
			return last, ErrLocked
		}
		closes := s.closes.Load()
		s.mu.Unlock()
		// The held grants' items, to name those the sync drops for a
		// stricter policy (they are gone from the cache after it).
		before := map[[16]byte]client.Grant{}
		for _, g := range ts.c.Cache().List() {
			before[g.GrantID] = g
		}
		res, err := ts.c.Sync(ctx)
		ts.c.ExpireGrants()
		cerr := s.teamCommit(ts, closes, func(v *vault.Vault) error {
			ts.lastSync = ts.c.Now()
			if err != nil {
				ts.lastErr = err.Error()
			} else {
				ts.lastErr = ""
				ts.alarms = append(ts.alarms, res.Alarms...)
				if len(ts.alarms) > client.MaxInboxAlarms {
					ts.alarms = ts.alarms[len(ts.alarms)-client.MaxInboxAlarms:]
				}
				for _, id := range res.Rerequest {
					ts.rerequest = append(ts.rerequest, rerequestLine(ts, id, before[id], ts.lastSync))
				}
				if len(ts.rerequest) > maxRerequest {
					ts.rerequest = ts.rerequest[len(ts.rerequest)-maxRerequest:]
				}
				// The missing receipts leave the client's list only once
				// audited: a failed audit keeps them (in the vault too), to
				// be reported by the next sync. The membership changes are
				// audited by teamPersistLocked, before the anchor past them
				// is written.
				if aerr := s.auditMissing(r, res.Missing); aerr != nil {
					return aerr
				}
				ts.c.ForgetReceipts(res.Missing)
				ts.receiptsMissing += len(res.Missing)
			}
			if perr := s.teamPersistLocked(v, ts); perr != nil {
				return perr
			}
			if err == nil {
				// P2-19: a change of the stuck tiers is audited once.
				if lines := stuckLines(res.Stuck); !slices.Equal(lines, ts.stuck) {
					e := event(audit.KindTeamSync, r)
					e.Decision, e.Method = "stuck", "stuck tiers of the scopes this member administers: none"
					if len(lines) > 0 {
						e.Method = "stuck tiers of the scopes this member administers: " + strings.Join(lines, "; ")
					}
					if err := s.appendKeyed(e); err != nil {
						return err
					}
					ts.stuck = lines
				}
			}
			if res != nil {
				for _, a := range res.Alerts {
					if err := s.appendKeyed(alertEvent(r, a)); err != nil {
						return err
					}
				}
				for _, a := range res.Alarms {
					e := event(audit.KindTeamAlarm, r)
					e.Decision, e.Method = "alarm", hw.CleanText(fmt.Sprintf("witness %x: %s; %s", a.Witness[:8], a.Reason, strings.Join(a.Evidence, "; ")))
					if a.Conflict {
						e.Decision = "alarm-conflict"
					}
					if err := s.appendKeyed(e); err != nil {
						return err
					}
				}
			}
			return teamSaveLocked(v, ts) // nothing to write: no save (B10)
		})
		if cerr != nil {
			return res, cerr
		}
		if err != nil {
			return res, err
		}
		last = res
		if err := ts.c.Ack(ctx, res.Next); err != nil {
			return res, err
		}
		if !res.More {
			break
		}
	}
	s.syncRules(ctx, ts, r, last)
	return last, nil
}

// syncRules, after a sync, judges a team admin's thresholds the sync read
// in its own session (res.Rules; none read: nothing to do): verified ones
// newer than the high-water mark advance it, a rollback is audited (once
// per kind while it lasts). Best effort: a failure changes nothing.
func (s *Server) syncRules(ctx context.Context, ts *teamSession, r *policy.Requester, res *client.SyncResult) {
	if res == nil || !res.RulesRead {
		return
	}
	s.lockMu()
	closes := s.closes.Load()
	s.mu.Unlock()
	_ = s.noteRules(ctx, ts, closes, r, s.rulesViewOf(ts, res.Rules), true)
}

// auditMissing audits each receipt a sync reported missing (P6-6: the
// server answered for a record of this member's action that the
// co-signed chain does not hold) as KindTeamSync "chain-missing". s.mu
// held.
func (s *Server) auditMissing(r *policy.Requester, missing []client.Receipt) error {
	for _, m := range missing {
		e := event(audit.KindTeamSync, r)
		e.Decision = "chain-missing"
		e.Method = fmt.Sprintf("chain record %d (%s) of this member's action is missing from the co-signed chain: the server did not keep it; tell your team admins",
			m.Index, m.Kind)
		if m.Kind == chain.KindVersion {
			e.Item = fmt.Sprintf("%x v%d", m.Item, m.V)
			e.Method = fmt.Sprintf("chain record %d (%s of item %x v%d) of this member's fetch is missing from the co-signed chain: the server did not keep it; tell your team admins",
				m.Index, m.Kind, m.Item, m.V)
		}
		if err := s.appendKeyed(e); err != nil {
			return err
		}
	}
	return nil
}

// auditPendingLocked audits, before teamPersistLocked writes the anchor:
// each change the log entries a sync or a refresh applied made to this
// member's memberships and roles (client.PendingChanges), as KindTeamLog
// "applied", each forgotten once audited, so that a lock before the next
// sync loses none (the anchor in the vault is past their entries only
// once they are audited); and receipts the load could not read. s.mu held.
func (s *Server) auditPendingLocked(ts *teamSession) error {
	if ts.receiptsLost != "" {
		e := event(audit.KindTeamSync, nil)
		e.Decision = "receipts-dropped"
		e.Method = hw.CleanText("the chain records of this member's actions still to check could not be read and are no longer checked: " + ts.receiptsLost)
		if err := s.appendKeyed(e); err != nil {
			return err
		}
		ts.receiptsLost = ""
	}
	for _, c := range ts.c.PendingChanges() {
		e := event(audit.KindTeamLog, nil)
		e.Decision, e.Action, e.Method = "allow", "applied", hw.CleanText(c)
		if err := s.appendKeyed(e); err != nil {
			return err
		}
		ts.c.ForgetChanges(1)
	}
	if n := ts.c.DroppedChanges(); n > 0 {
		e := event(audit.KindTeamLog, nil)
		e.Decision, e.Action = "allow", "applied"
		e.Method = fmt.Sprintf("%d more changes to this member's memberships and roles were applied while the audit failed; they were not kept one by one", n)
		if err := s.appendKeyed(e); err != nil {
			return err
		}
		ts.c.ForgetDroppedChanges(n)
	}
	return nil
}

// stuckLines says each stuck tier (P2-7, P2-19), e.g. "scope ops, tier
// sensitive: 2 admins, needs 3 (k = 2); no new grants".
func stuckLines(l []teamlog.StuckTier) []string {
	var out []string
	for _, s := range l {
		out = append(out, fmt.Sprintf("scope %s, tier %s: %d admins, needs %d (k = %d); no new grants",
			hw.CleanText(s.Scope), tierName(items.Tier(s.Tier)), s.Admins, s.K+1, s.K))
	}
	return out
}

// maxRerequest caps TeamStatus.Rerequest.
const maxRerequest = 32

// rerequestLine tells the member that grant id (g: the grant as held
// before the sync, if known) was dropped at at: a stricter policy, or an
// approver who joined the grantee group (SyncResult.Rerequest).
func rerequestLine(ts *teamSession, id [16]byte, g client.Grant, at time.Time) string {
	what := fmt.Sprintf("grant %x", id[:8])
	if g.GrantID == id {
		what += " on " + itemLabel(ts, g.ItemID, hw.CleanText(g.Scope))
	}
	return fmt.Sprintf("%s: dropped at %s, the item's policy now needs more approvals than it has, or an approver joined the grantee group; "+
		"request access again (coffer team request)",
		what, at.UTC().Format(time.RFC3339))
}

// teamJobs runs one kind of background job of ts (no prompt), as
// teamReshare and teamGroupJobs do: nothing unless ts is still the
// session; run does the network I/O outside s.mu and returns what to
// audit (nil: nothing done); that is recorded under s.mu only if no lock
// happened since (teamCommit). A lock during run wipes the team secrets
// and ends it with ErrLocked (the client's calls are cancelled); the next
// tick of the new session lists again the jobs not yet done on the server;
// a job the server finished before the lock, whose record the lock then
// kept from being written, is not audited again (its signed objects stay
// on the server: the re-share sub-shares, the group key and wraps).
func (s *Server) teamJobs(ts *teamSession, run func(ctx context.Context) (record func())) {
	s.lockMu()
	if s.team != ts || s.v == nil {
		s.mu.Unlock()
		return
	}
	closes := s.closes.Load()
	s.mu.Unlock()
	record := run(context.Background())
	if record == nil {
		return
	}
	_ = s.teamCommit(ts, closes, func(*vault.Vault) error {
		record()
		return nil
	})
}

// teamReshare runs this member's re-share jobs (P2-16) after a background
// sync (teamJobs): no prompt (it reveals no a_v and grants nobody
// access), and each job done audited as KindTeamReshare with its senders
// and the SHA-256 of each sub-share (P2-17).
func (s *Server) teamReshare(ts *teamSession) {
	s.teamJobs(ts, func(ctx context.Context) func() {
		// A job that fails (or a lock: ErrLocked) is listed again at the
		// next tick; what was done before it is in res either way.
		res, _ := ts.c.Reshare(ctx)
		if len(res.Sent)+len(res.Derived) == 0 {
			return nil
		}
		return func() {
			for _, d := range res.Sent {
				s.auditReshare(ts, d, "send")
			}
			for _, d := range res.Derived {
				s.auditReshare(ts, d, "derive")
			}
		}
	})
}

// teamGroupJobs runs this member's group key jobs (P3-4, P3-14) after a
// background sync (teamJobs), when the verified state has it in a group:
// making a group's key at its current re-key count (and re-wrapping the
// shares of the group's grants to it), or wrapping the key to newcomers.
// No prompt: each is checked against the verified membership
// (client.GroupJobs), grants nobody access beyond it, and the group
// private keys it opens are wiped before it returns (never persisted,
// P3-12). Each job done is audited as KindTeamGroupKey; a refused one is
// audited by the client's event.
func (s *Server) teamGroupJobs(ts *teamSession) {
	if st := ts.c.State(); st == nil || len(st.GroupsOf(ts.c.Keys().KeyID())) == 0 {
		return
	}
	s.teamJobs(ts, func(ctx context.Context) func() {
		res, _ := ts.c.GroupJobs(ctx)
		if len(res.Keys)+len(res.Wraps) == 0 {
			return nil
		}
		return func() {
			for _, d := range res.Keys {
				s.auditGroupJob(ts, d, "key")
			}
			for _, d := range res.Wraps {
				s.auditGroupJob(ts, d, "wrap")
			}
		}
	})
}

// auditGroupJob records one group key job done (best effort, as
// auditReshare). s.mu held.
func (s *Server) auditGroupJob(ts *teamSession, d client.GroupJobDone, action string) {
	g := groupLabel(ts.c.State(), d.Group)
	e := event(audit.KindTeamGroupKey, nil)
	e.Item, e.Decision, e.Action = "group "+g, "allow", action
	e.Method = fmt.Sprintf("group %s rekey %d: %d wraps, %d re-wraps", g, d.Rekey, d.Wrapped, d.Rewrapped)
	s.auditBestEffort(e)
}

// auditReshare records one re-share job done (best effort, like the
// client's refusals: the job is done on the server either way). The
// sender key ids and sub-share hashes are compact (8-byte key id, base64
// SHA-256) so 64 of them fit one audit field. s.mu held.
func (s *Server) auditReshare(ts *teamSession, d client.ReshareDone, action string) {
	var b strings.Builder
	what := "sent sub-shares"
	if action == "derive" {
		what = "derived a share"
	}
	fmt.Fprintf(&b, "team-reshare %s: version %d, epoch %d; senders", what, d.V, d.Epoch)
	for _, id := range d.Senders {
		fmt.Fprintf(&b, " %x", id[:8])
	}
	b.WriteString("; sub-share sha256")
	for _, h := range d.SubShareHashes {
		b.WriteString(" " + base64.RawStdEncoding.EncodeToString(h[:]))
	}
	e := event(audit.KindTeamReshare, nil)
	e.Item, e.ItemID, e.Decision, e.Action = itemLabel(ts, d.ItemID, ""), hex.EncodeToString(d.ItemID[:]), "allow", action
	e.Method = b.String()
	s.auditBestEffort(e)
}

// ---- codes (founding, invites) ----

// foundParams is what the first founder's team-found-start hands to the
// second (a secret: it holds the bootstrap token and the knock key).
type foundParams struct {
	TeamID    [16]byte
	TeamName  string
	Addr      string
	Node      []byte
	Knock     []byte
	Token     [32]byte
	Witnesses [][]byte
	Quorum    uint8
	Created   int64
	APublic   []byte
	AName     string
}

func (p foundParams) marshal() []byte {
	var e wire.Enc
	e.U8(1)
	e.Fixed(p.TeamID[:])
	e.String(p.TeamName)
	e.String(p.Addr)
	e.Bytes(p.Node)
	e.Bytes(p.Knock)
	e.Fixed(p.Token[:])
	e.U16(uint16(len(p.Witnesses)))
	for _, w := range p.Witnesses {
		e.Bytes(w)
	}
	e.U8(p.Quorum)
	e.U64(uint64(p.Created))
	e.Bytes(p.APublic)
	e.String(p.AName)
	return e.Out()
}

func unmarshalFoundParams(b []byte) (foundParams, error) {
	d := wire.NewDec(b, 64<<10)
	var p foundParams
	if d.U8() != 1 {
		return p, fmt.Errorf("%w: not a founding code", ErrBadRequest)
	}
	copy(p.TeamID[:], d.Fixed(16))
	p.TeamName, p.Addr = d.String(256), d.String(64)
	p.Node, p.Knock = d.Bytes(64), d.Bytes(64)
	copy(p.Token[:], d.Fixed(32))
	n := d.U16()
	if n > 32 {
		return p, fmt.Errorf("%w: too many witnesses", ErrBadRequest)
	}
	for range n {
		p.Witnesses = append(p.Witnesses, d.Bytes(64))
	}
	p.Quorum, p.Created = d.U8(), int64(d.U64())
	p.APublic, p.AName = d.Bytes(identity.PublicSize), d.String(256)
	if err := d.Done(); err != nil {
		return p, fmt.Errorf("%w: founding code: %v", ErrBadRequest, err)
	}
	if _, err := netip.ParseAddrPort(p.Addr); err != nil {
		return p, fmt.Errorf("%w: founding code: the server address is not a literal IP:port", ErrBadRequest)
	}
	return p, nil
}

// genesis builds the genesis entry body both founders sign.
func (p foundParams) genesis(bPub identity.Public, bName string) ([]byte, error) {
	aPub, err := identity.UnmarshalPublic(p.APublic)
	if err != nil {
		return nil, err
	}
	ap, err := netip.ParseAddrPort(p.Addr)
	if err != nil {
		return nil, fmt.Errorf("%w: server address must be a literal IP:port", ErrBadRequest)
	}
	var wits []ed25519.PublicKey
	for _, w := range p.Witnesses {
		wits = append(wits, ed25519.PublicKey(w))
	}
	g := teamlog.Genesis{
		Header:    teamlog.Header{TeamID: p.TeamID, Proposer: wire.KeyID(aPub.Sign)},
		Name:      p.TeamName,
		Founders:  [2]teamlog.Founder{{Public: aPub, Name: p.AName}, {Public: bPub, Name: bName}},
		Nodes:     []teamlog.Node{{Key: ed25519.PublicKey(p.Node), Role: teamlog.RoleLog, Addr: p.Addr}},
		Witnesses: wits,
		Quorum:    p.Quorum,
		KnockPort: ap.Port(),
		Created:   p.Created,
	}
	return g.Marshal(), nil
}

// joinCode is the second founder's answer.
type joinCode struct {
	BPublic []byte
	BName   string
	Body    []byte
	Sig     []byte
}

func (j joinCode) marshal() []byte {
	var e wire.Enc
	e.U8(1)
	e.Bytes(j.BPublic)
	e.String(j.BName)
	e.Bytes(j.Body)
	e.Bytes(j.Sig)
	return e.Out()
}

func unmarshalJoinCode(b []byte) (joinCode, error) {
	d := wire.NewDec(b, 64<<10)
	var j joinCode
	if d.U8() != 1 {
		return j, fmt.Errorf("%w: not a founder's answer", ErrBadRequest)
	}
	j.BPublic, j.BName, j.Body, j.Sig = d.Bytes(identity.PublicSize), d.String(256), d.Bytes(32<<10), d.Bytes(64)
	if err := d.Done(); err != nil {
		return j, fmt.Errorf("%w: founder's answer: %v", ErrBadRequest, err)
	}
	return j, nil
}

// inviteCode is what an admin hands a newcomer (spec §9.2), a secret (the
// token and the invite's knock key). It carries the server's literal
// address and key, the team-id, the genesis hash and a co-signed head the
// newcomer pins (the log it accepts must start at that genesis and extend
// that head), the scope invited to, the invite's own knock key (never the
// team's: carry-forward N13) and the one-time token, valid until Expires.
type inviteCode struct {
	TeamID   [16]byte
	Genesis  [32]byte
	TeamName string
	Addr     string
	Node     []byte
	Head     []byte // proto.MarshalCoSigned of the admin's newest head
	Scope    string
	Knock    []byte
	Token    [32]byte
	Expires  int64
}

// maxInviteCode caps a decoded invite code (a head with a few witness
// co-signatures fits many times over).
const maxInviteCode = 32 << 10

func (c inviteCode) marshal() []byte {
	var e wire.Enc
	e.U8(2)
	e.Fixed(c.TeamID[:])
	e.Fixed(c.Genesis[:])
	e.String(c.TeamName)
	e.String(c.Addr)
	e.Bytes(c.Node)
	e.Bytes(c.Head)
	e.String(c.Scope)
	e.Bytes(c.Knock)
	e.Fixed(c.Token[:])
	e.U64(uint64(c.Expires))
	return e.Out()
}

func unmarshalInviteCode(b []byte) (inviteCode, error) {
	d := wire.NewDec(b, maxInviteCode)
	var c inviteCode
	if d.U8() != 2 {
		return c, fmt.Errorf("%w: not an invite code", ErrBadRequest)
	}
	copy(c.TeamID[:], d.Fixed(16))
	copy(c.Genesis[:], d.Fixed(32))
	c.TeamName, c.Addr = d.String(256), d.String(64)
	c.Node, c.Head = d.Bytes(64), d.Bytes(maxInviteCode)
	c.Scope = d.String(proto.MaxName)
	c.Knock = d.Bytes(64)
	copy(c.Token[:], d.Fixed(32))
	c.Expires = int64(d.U64())
	if err := d.Done(); err != nil {
		return c, fmt.Errorf("%w: invite code: %v", ErrBadRequest, err)
	}
	if _, err := netip.ParseAddrPort(c.Addr); err != nil {
		return c, fmt.Errorf("%w: invite code: the server address is not a literal IP:port", ErrBadRequest)
	}
	return c, nil
}

// inviteB32 is the invite code's text form: base32 (RFC 4648, no
// padding), which survives being read out, typed and line-wrapped.
var inviteB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// inviteText is an invite code as printed (and written to a file by the
// CLI): base32 in groups of 8, 8 groups a line. It wipes raw.
func inviteText(raw []byte) []byte {
	defer secmem.Wipe(raw)
	enc := make([]byte, inviteB32.EncodedLen(len(raw)))
	inviteB32.Encode(enc, raw)
	defer secmem.Wipe(enc)
	out := make([]byte, 0, len(enc)+len(enc)/8+1)
	for i := 0; i < len(enc); i += 8 {
		if i > 0 {
			if i%64 == 0 {
				out = append(out, '\n')
			} else {
				out = append(out, '-')
			}
		}
		out = append(out, enc[i:min(i+8, len(enc))]...)
	}
	return out
}

// inviteFromText decodes an invite code's text: case, whitespace and
// dashes do not matter. The result is a private copy (the caller wipes).
func inviteFromText(t []byte) ([]byte, error) {
	clean := make([]byte, 0, len(t))
	for _, c := range t {
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-':
		case c >= 'a' && c <= 'z':
			clean = append(clean, c-'a'+'A')
		default:
			clean = append(clean, c)
		}
	}
	defer secmem.Wipe(clean)
	out := make([]byte, inviteB32.DecodedLen(len(clean)))
	n, err := inviteB32.Decode(out, clean)
	if err != nil {
		secmem.Wipe(out)
		return nil, fmt.Errorf("%w: the invite code is not base32", ErrBadRequest)
	}
	return out[:n], nil
}

// codeText is a code as the user copies it: base64 (N4).
func codeText(b []byte) []byte {
	defer secmem.Wipe(b)
	return b64(b)
}

// secretCode decodes the request's secret as a base64 code (a private
// copy; the caller wipes it).
func secretCode(q *Request) ([]byte, error) {
	var out []byte
	err := q.withSecret(func() error {
		out = unb64(bytes.Clone(bytes.TrimSpace(q.Secret)))
		return nil
	})
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("%w: the code is not base64", ErrBadRequest)
	}
	return out, nil
}

// newIdentityLocked stores a new identity item. s.mu held.
func newIdentityLocked(v *vault.Vault, id *identity.Identity, teamName, addr string, node, knock []byte, knockCreated int64,
	genesis *[32]byte, founding []byte) error {
	if _, ok := teamItem(v); ok {
		return fmt.Errorf("%w: this vault already holds a team identity", ErrExists)
	}
	vals := map[string][]byte{
		"team-id":       []byte(hex.EncodeToString(id.TeamID[:])),
		"sign-key":      b64(id.Sign),
		"enc-seed":      b64(id.EncSeed),
		"server":        []byte(addr),
		"team-name":     []byte(teamName),
		"node-key":      b64(node),
		"knock-key":     b64(knock),
		"knock-created": []byte(strconv.FormatInt(knockCreated, 10)),
	}
	defer func() {
		secmem.Wipe(vals["sign-key"])
		secmem.Wipe(vals["enc-seed"])
		secmem.Wipe(vals["knock-key"])
	}()
	if genesis != nil {
		vals["genesis"] = b64(genesis[:])
	}
	if founding != nil {
		vals["founding"] = founding
	}
	return putInternal(v, nil, teamIdentityName, vault.TypeTeamIdentity, vals)
}

// ---- founding ----

// opTeamFoundStart: the first founder. Args name (own), team, server
// (IP:port), node (base64 server key), witnesses (comma-separated base64
// keys), quorum; Secret: parts "token" (the server's bootstrap token, 32
// bytes) and "knock" (its bootstrap knock key). Answers the founding code
// (Secret) for the second founder.
func (s *Server) opTeamFoundStart(ctx context.Context, r policy.Requester, q *Request) Response {
	a := q.Args
	p := foundParams{TeamName: a["team"], Addr: a["server"], AName: a["name"]}
	node, err := client.B64.DecodeString(a["node"])
	if err != nil || len(node) != ed25519.PublicKeySize {
		return fail(badRequest("node: the server's base64 Ed25519 key"))
	}
	p.Node = node
	for _, w := range strings.Split(a["witnesses"], ",") {
		k, err := client.B64.DecodeString(strings.TrimSpace(w))
		if err != nil || len(k) != ed25519.PublicKeySize {
			return fail(badRequest("witnesses: comma-separated base64 Ed25519 keys"))
		}
		p.Witnesses = append(p.Witnesses, k)
	}
	qn, err := strconv.ParseUint(a["quorum"], 10, 8)
	if err != nil || qn < 1 || qn > uint64(len(p.Witnesses)) {
		return fail(badRequest("quorum: 1 to the number of witnesses"))
	}
	p.Quorum = uint8(qn)
	if _, err := netip.ParseAddrPort(p.Addr); err != nil {
		return fail(badRequest("server: a literal IP:port (no host names)"))
	}
	if p.TeamName == "" || p.AName == "" {
		return fail(badRequest("team and name are required"))
	}
	err = q.withSecret(func() error {
		parts, ok := decodeParts(q.Secret)
		if !ok || len(parts["token"]) != 32 || len(parts["knock"]) == 0 {
			return badRequest("secret: parts token (32 bytes) and knock")
		}
		copy(p.Token[:], parts["token"])
		p.Knock = bytes.Clone(parts["knock"])
		return nil
	})
	if err != nil {
		return fail(err)
	}
	pk := s.wipe.park(p.Knock, p.Token[:])
	defer func() { s.wipe.unpark(pk); secmem.Wipe(p.Knock); secmem.Wipe(p.Token[:]) }()
	s.lockMu()
	if s.v == nil {
		s.deniedLocked(r, q)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	if _, ok := teamItem(s.v); ok {
		s.mu.Unlock()
		return fail(fmt.Errorf("%w: this vault already holds a team identity", ErrExists))
	}
	v, closes := s.v, s.closes.Load()
	s.touchLocked()
	s.mu.Unlock()
	wits := make([]string, len(p.Witnesses))
	for i, w := range p.Witnesses {
		wits[i] = client.KeyFingerprint(w)
	}
	if err := s.teamConfirm(ctx, v, r, "team "+p.TeamName, fmt.Sprintf("found team %q on %q as %q", p.TeamName, p.Addr, p.AName),
		append([]string{"server: " + p.Addr, "server node key: " + client.KeyFingerprint(p.Node),
			fmt.Sprintf("witness quorum: %d of %d", p.Quorum, len(wits))}, append(prefixed("witness key: ", wits),
			"your fingerprint: made after you confirm, then printed for the second founder to compare",
			fmt.Sprintf("team name: %q", p.TeamName), fmt.Sprintf("your name: %q", p.AName))...)...); err != nil {
		return s.preRefuse(r, "team-found-start", "team "+p.TeamName, err)
	}
	rand.Read(p.TeamID[:])
	p.Created = s.teamClock()().Unix()
	id, err := identity.New(p.TeamID)
	if err != nil {
		return fail(err)
	}
	defer id.Wipe()
	pid := s.wipe.parkFuncs(id.Wipe)
	defer s.wipe.unpark(pid)
	p.APublic = id.Public().Marshal()
	code := p.marshal()
	pc := s.wipe.park(code)
	defer func() { s.wipe.unpark(pc); secmem.Wipe(code) }()
	var out []byte
	s.lockMu()
	defer s.mu.Unlock()
	if s.v == nil || s.closes.Load() != closes || s.wipe.isWiped(pid) {
		return fail(ErrLocked)
	}
	fc := b64(code)
	err = newIdentityLocked(s.v, id, p.TeamName, p.Addr, p.Node, p.Knock, 0, nil, fc)
	secmem.Wipe(fc)
	if err != nil {
		return fail(err)
	}
	e := event(audit.KindTeamFound, &r)
	e.Item, e.Decision, e.Method, e.Action = "team "+p.TeamName, "allow", "team-found-start", "found-start"
	if err := s.appendKeyed(e); err != nil {
		return fail(err)
	}
	out = codeText(bytes.Clone(code))
	return Response{OK: true, Secret: out, Data: mustJSON(map[string]string{"fingerprint": identity.Fingerprint(p.TeamID, id.Public())})}
}

// opTeamFoundJoin: the second founder. Arg name; Secret: the founding
// code. It stores its identity, signs the genesis, and answers the code
// for team-found-finish (Secret).
func (s *Server) opTeamFoundJoin(ctx context.Context, r policy.Requester, q *Request) Response {
	raw, err := secretCode(q)
	if err != nil {
		return fail(err)
	}
	pr := s.wipe.park(raw)
	defer func() { s.wipe.unpark(pr); secmem.Wipe(raw) }()
	p, err := unmarshalFoundParams(raw)
	pp := s.wipe.park(p.Knock, p.Token[:]) // B1: owned through the prompt
	defer func() { s.wipe.unpark(pp); secmem.Wipe(p.Knock); secmem.Wipe(p.Token[:]) }()
	if err != nil {
		return fail(err)
	}
	aPub, err := identity.UnmarshalPublic(p.APublic)
	if err != nil {
		return fail(badRequest("founding code: bad founder key"))
	}
	name := q.Args["name"]
	if name == "" {
		return fail(badRequest("name is required"))
	}
	s.lockMu()
	if s.v == nil {
		s.deniedLocked(r, q)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	v, closes := s.v, s.closes.Load()
	s.touchLocked()
	s.mu.Unlock()
	aFP := identity.Fingerprint(p.TeamID, aPub)
	reason := fmt.Sprintf("co-found team %q on %q with %q (fingerprint %s)", p.TeamName, p.Addr, p.AName, aFP)
	if err := s.teamConfirm(ctx, v, r, "team "+p.TeamName, reason,
		"first founder's fingerprint: "+aFP+" (compare it in full with the one they read out to you)",
		"your fingerprint: made after you confirm, then printed for the first founder to compare",
		fmt.Sprintf("team id: %x", p.TeamID), "server: "+p.Addr, "server node key: "+client.KeyFingerprint(p.Node),
		fmt.Sprintf("first founder's name: %q", p.AName), fmt.Sprintf("team name: %q", p.TeamName), fmt.Sprintf("your name: %q", name)); err != nil {
		return s.preRefuse(r, "team-found-join", "team "+p.TeamName, err)
	}
	id, err := identity.New(p.TeamID)
	if err != nil {
		return fail(err)
	}
	defer id.Wipe()
	pid := s.wipe.parkFuncs(id.Wipe)
	defer s.wipe.unpark(pid)
	body, err := p.genesis(id.Public(), name)
	if err != nil {
		return fail(err)
	}
	ghash := teamlog.EntryHash(teamlog.KindGenesis, body)
	sig := wire.Sign(id.Sign, teamlog.KindGenesis.Domain(), body)
	jc := joinCode{BPublic: id.Public().Marshal(), BName: name, Body: body, Sig: sig.Sig}
	s.lockMu()
	defer s.mu.Unlock()
	if s.v == nil || s.closes.Load() != closes || s.wipe.isWiped(pid) || s.wipe.isWiped(pr) || s.wipe.isWiped(pp) {
		return fail(ErrLocked)
	}
	if err := newIdentityLocked(s.v, id, p.TeamName, p.Addr, p.Node, p.Knock, 0, &ghash, nil); err != nil {
		return fail(err)
	}
	e := event(audit.KindTeamFound, &r)
	e.Item, e.Decision, e.Method, e.Action = "team "+p.TeamName, "allow", "team-found-join", "found-join"
	if err := s.appendKeyed(e); err != nil {
		return fail(err)
	}
	return Response{OK: true, Secret: codeText(jc.marshal()), Data: mustJSON(map[string]string{"fingerprint": identity.Fingerprint(p.TeamID, id.Public())})}
}

// opTeamFoundFinish: the first founder again. Secret: the second
// founder's answer. It checks the genesis is the one its own parameters
// give, with the second founder's valid signature, signs it, and appends
// it to the fresh server with the bootstrap token.
func (s *Server) opTeamFoundFinish(ctx context.Context, r policy.Requester, q *Request) Response {
	raw, err := secretCode(q)
	if err != nil {
		return fail(err)
	}
	jc, err := unmarshalJoinCode(raw)
	if err != nil {
		return fail(err)
	}
	bPub, err := identity.UnmarshalPublic(jc.BPublic)
	if err != nil {
		return fail(badRequest("answer: bad founder key"))
	}
	s.lockMu()
	if s.v == nil {
		s.deniedLocked(r, q)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	it, ok := teamItem(s.v)
	if !ok {
		s.mu.Unlock()
		return fail(errNoTeam)
	}
	fcode := unb64(reveal(s.v, it, "founding"))
	sign := unb64(reveal(s.v, it, "sign-key"))
	pinned := unb64(reveal(s.v, it, "genesis"))
	v, closes, itemID := s.v, s.closes.Load(), it.ID
	s.touchLocked()
	s.mu.Unlock()
	pk := s.wipe.park(fcode, sign)
	defer func() { s.wipe.unpark(pk); secmem.Wipe(fcode); secmem.Wipe(sign) }()
	if fcode == nil || len(sign) != ed25519.PrivateKeySize {
		return fail(fmt.Errorf("%w: no founding under way in this vault", ErrNotFound))
	}
	p, err := unmarshalFoundParams(fcode)
	pp := s.wipe.park(p.Knock, p.Token[:]) // B1
	defer func() { s.wipe.unpark(pp); secmem.Wipe(p.Knock); secmem.Wipe(p.Token[:]) }()
	if err != nil {
		return fail(err)
	}
	want, err := p.genesis(bPub, jc.BName)
	if err != nil {
		return fail(err)
	}
	bsig := wire.Signed{Alg: wire.AlgEd25519, Signer: wire.KeyID(bPub.Sign), Domain: teamlog.KindGenesis.Domain(), Body: want, Sig: jc.Sig}
	if !bytes.Equal(want, jc.Body) || bsig.Verify(bPub.Sign) != nil {
		return fail(fmt.Errorf("%w: the answer is not a signature of this team's genesis", ErrBadRequest))
	}
	resume := q.Args["resume"] == "1"
	ghash := teamlog.EntryHash(teamlog.KindGenesis, want)
	if resume && !bytes.Equal(pinned, ghash[:]) {
		// A real interruption pinned this genesis before any send; resume
		// never pins (and so never activates) one the user did not see.
		return fail(fmt.Errorf("%w: resume=1 needs this genesis already pinned by an earlier team-found-finish; run it without resume", ErrBadRequest))
	}
	reason := fmt.Sprintf("create team %q with %q (fingerprint %s)", p.TeamName, jc.BName, identity.Fingerprint(p.TeamID, bPub))
	if resume {
		reason = fmt.Sprintf("finish founding team %q with %q (fingerprint %s); the server already holds its genesis",
			p.TeamName, jc.BName, identity.Fingerprint(p.TeamID, bPub))
	}
	mine := "(unknown: the founding code holds no valid key)"
	if aPub, err := identity.UnmarshalPublic(p.APublic); err == nil {
		mine = identity.Fingerprint(p.TeamID, aPub)
	}
	if err := s.teamConfirm(ctx, v, r, "team "+p.TeamName, reason,
		"second founder's fingerprint: "+identity.Fingerprint(p.TeamID, bPub)+" (compare it in full with the one they read out to you)",
		"your fingerprint: "+mine+" (read it out to them)",
		fmt.Sprintf("team id: %x", p.TeamID), "server: "+p.Addr,
		fmt.Sprintf("second founder's name: %q", jc.BName), fmt.Sprintf("team name: %q", p.TeamName), fmt.Sprintf("your name: %q", p.AName)); err != nil {
		return s.preRefuse(r, "team-found-finish", "team "+p.TeamName, err)
	}
	// B7: a lock during the prompt ends here.
	if s.closes.Load() != closes || s.wipe.isWiped(pk) || s.wipe.isWiped(pp) {
		return fail(ErrLocked)
	}
	asig := wire.Sign(ed25519.PrivateKey(sign), teamlog.KindGenesis.Domain(), want)
	e := teamlog.Entry{Kind: teamlog.KindGenesis, Body: want, Sigs: []wire.Signed{asig, bsig}}
	slices.SortFunc(e.Sigs, func(a, b wire.Signed) int { return bytes.Compare(a.Signer[:], b.Signer[:]) })
	if _, err := teamlog.Apply(nil, e); err != nil {
		return fail(fmt.Errorf("%w: genesis refused: %v", ErrBadRequest, err))
	}
	// B7: the genesis is pinned before the server can take it, so a lock
	// between the two loses nothing: team-found-finish again with
	// resume=1 finishes locally, and the first sync checks the server
	// holds exactly this genesis. The founding marker stays until then.
	// Both commits check the identity is still the one this op began
	// with, founding still due: a team-reset and a new identity in
	// between get nothing pinned.
	same := func(v *vault.Vault) (vault.Item, error) {
		cur, ok := teamItem(v)
		if !ok {
			return cur, errIdentityChanged
		}
		if _, due := cur.Field("founding"); !due || !sameIdentity(v, cur, itemID, ed25519.PrivateKey(sign).Public().(ed25519.PublicKey)) {
			return cur, errIdentityChanged
		}
		return cur, nil
	}
	err = s.teamCommit(nil, closes, func(v *vault.Vault) error {
		cur, err := same(v)
		if err != nil {
			return err
		}
		g := unb64(reveal(v, cur, "genesis"))
		if len(g) > 0 && !bytes.Equal(g, ghash[:]) {
			return fmt.Errorf("%w: this vault pinned another genesis", ErrBadRequest)
		}
		if resume && len(g) == 0 {
			return errIdentityChanged // the pin checked before the prompt is gone
		}
		if err := putInternal(v, &cur, teamIdentityName, vault.TypeTeamIdentity, map[string][]byte{"genesis": b64(ghash[:])}); err != nil {
			return err
		}
		return saveVault(v)
	})
	if err != nil {
		return teamFail(err)
	}
	if !resume {
		ep := client.Endpoint{Addr: p.Addr, Node: ed25519.PublicKey(p.Node), Knock: p.Knock, Dial: s.teamDial}
		bctx, cancel := s.teamCtx(ctx, closes)
		err = client.Bootstrap(bctx, ep, ed25519.PrivateKey(sign), p.Token, e) // N14: built before dialling
		cancel()
		if err != nil && s.closes.Load() != closes {
			err = ErrLocked
		}
		if err != nil {
			return s.preRefuse(r, "team-found-finish", "team "+p.TeamName, err)
		}
	}
	err = s.teamCommit(nil, closes, func(v *vault.Vault) error {
		cur, err := same(v)
		if err != nil {
			return err
		}
		if err := putInternal(v, &cur, teamIdentityName, vault.TypeTeamIdentity, map[string][]byte{}, "founding"); err != nil {
			return err
		}
		ev := event(audit.KindTeamFound, &r)
		ev.Item, ev.Decision, ev.Method, ev.Action = "team "+p.TeamName, "allow", "team-found-finish", "found-finish"
		if resume {
			ev.Method += " (resumed)"
		}
		return s.appendKeyed(ev)
	})
	return teamFail(err)
}

// teamCtx is ctx canceled by a lock (closes moving) as well: for calls
// made before a session exists (founding, joining).
func (s *Server) teamCtx(ctx context.Context, closes uint64) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	p := s.wipe.parkFuncs(cancel)
	if s.closes.Load() != closes {
		cancel()
	}
	return ctx, func() { s.wipe.unpark(p); cancel() }
}

// ---- invite and join ----

// InviteLife is how long an invite code is valid (spec §9.2; the server
// refuses longer).
const InviteLife = 7 * 24 * time.Hour

// opTeamInvite (team admins, or an admin of the scope named): Arg scope
// (optional: the scope the newcomer is invited to). After a presence
// prompt it registers a one-time token for 7 days under this admin's
// signed approval, with the invite's own knock key, and answers the
// invite code (Secret: base32 text, to print or write to a file and hand
// the newcomer out of band). The code pins the team-id, the genesis and
// the newest co-signed head this agent verified.
func (s *Server) opTeamInvite(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	if ts.c.State() == nil {
		if _, err := s.teamSyncNow(ctx, ts, &r); err != nil {
			return s.teamRefuse(ts, closes, r, "team-invite", "", "", err)
		}
	}
	st := ts.c.State()
	head, _ := ts.c.Head()
	if st == nil || head == nil || st.GenesisHash == ([32]byte{}) {
		return s.teamRefuse(ts, closes, r, "team-invite", "", "", fmt.Errorf("%w: no verified log yet; an invite must pin the genesis", client.ErrNoHead))
	}
	scope := q.Args["scope"]
	me := ts.c.Keys().KeyID()
	switch {
	case scope != "" && st.Scopes[scope] == nil:
		return fail(badRequest("no scope %q in the team", scope))
	case !st.TeamAdmins[me] && (scope == "" || !st.Scopes[scope][me]):
		return teamFail(fmt.Errorf("%w: invites are made by team admins, or by an admin of the scope invited to", client.ErrNotAdmin))
	}
	teamName := st.Name
	where := ""
	if scope != "" {
		where = fmt.Sprintf(" to scope %q", scope)
	}
	// The code opens the server's port and asks to join: presence first,
	// nothing is registered or released on a refusal.
	if err := s.teamConfirm(ctx, v, r, "team "+teamName,
		fmt.Sprintf("create a one-time invite code%s, valid 7 days (whoever holds it can reach the team server and ask to join)", where)); err != nil {
		return s.teamRefuse(ts, closes, r, "team-invite", "team "+teamName, "", err)
	}
	var token [32]byte
	rand.Read(token[:])
	knock := make([]byte, proto.InviteKnockSize)
	rand.Read(knock)
	pt := s.wipe.park(token[:], knock) // B1: owned until returned
	defer func() { s.wipe.unpark(pt); secmem.Wipe(token[:]); secmem.Wipe(knock) }()
	notAfter := ts.c.Now().Add(InviteLife - time.Minute)
	th := sha256.Sum256(token[:])
	id := hex.EncodeToString(th[:])
	// B3: the invite is on record before it is registered, so a lock in
	// between cannot leave a live invite nobody audited.
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		if s.wipe.isWiped(pt) {
			return ErrLocked
		}
		e := event(audit.KindTeamAdmit, &r)
		e.Item, e.Decision, e.Action = "team "+teamName, "allow", "invite"
		e.Method = fmt.Sprintf("team-invite: invite %s requested, scope %q, until %s", id, scope, notAfter.UTC().Format(time.RFC3339))
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	if err := ts.c.Invite(ctx, token, knock, notAfter, scope); err != nil {
		return s.teamRefuse(ts, closes, r, "team-invite", "team "+teamName, "", err)
	}
	ic := inviteCode{TeamID: ts.c.TeamID(), Genesis: st.GenesisHash, TeamName: teamName, Addr: ts.c.Addr(), Node: ts.c.Node(),
		Head: proto.MarshalCoSigned(*head), Scope: scope, Knock: knock, Token: token, Expires: notAfter.Unix()}
	var out []byte
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		if s.wipe.isWiped(pt) {
			return ErrLocked
		}
		out = inviteText(ic.marshal())
		return nil
	})
	if err != nil {
		return teamFail(err)
	}
	resp := okData(map[string]any{"id": id, "scope": scope, "expires": notAfter.UTC()})
	resp.Secret = out
	return resp
}

// opTeamInviteCancel (the inviting admin, a team admin, or an admin of the
// invite's scope; R37): Arg id (team-invite's id: the token's SHA-256 in
// hex), or Secret: the invite code. After a presence prompt the server
// deletes the invite and its knock key: unused, or used but not yet
// admitted (its newcomer can then no longer reach the server).
func (s *Server) opTeamInviteCancel(ctx context.Context, r policy.Requester, q *Request) Response {
	var th [32]byte
	byCode := false
	err := q.withSecret(func() error {
		if len(q.Secret) == 0 {
			return nil
		}
		byCode = true
		raw, err := inviteFromText(q.Secret)
		if err != nil {
			return badRequest("not an invite code")
		}
		defer secmem.Wipe(raw)
		ic, err := unmarshalInviteCode(raw)
		if err != nil {
			return badRequest("not an invite code")
		}
		th = sha256.Sum256(ic.Token[:])
		secmem.Wipe(ic.Token[:])
		secmem.Wipe(ic.Knock)
		return nil
	})
	if err != nil {
		return fail(err)
	}
	if !byCode {
		b, err := hex.DecodeString(q.Args["id"])
		if err != nil || len(b) != 32 {
			return fail(badRequest("id: the invite id team-invite answered (64 hex digits), or the code as the secret"))
		}
		th = [32]byte(b)
	}
	id := hex.EncodeToString(th[:])
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	if ts.c.State() == nil {
		if _, err := s.teamSyncNow(ctx, ts, &r); err != nil {
			return s.teamRefuse(ts, closes, r, "team-invite-cancel", "invite "+id, "", err)
		}
	}
	if err := s.teamConfirm(ctx, v, r, "invite "+id[:16], "cancel this invite (its code stops working; a newcomer who used it and is not yet admitted can no longer reach the team server)"); err != nil {
		return s.teamRefuse(ts, closes, r, "team-invite-cancel", "invite "+id, "", err)
	}
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		e := event(audit.KindTeamAdmit, &r)
		e.Item, e.Decision, e.Action, e.Method = "invite "+id, "allow", "invite-cancel", "team-invite-cancel: invite "+id+" cancel requested"
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	if err := ts.c.CancelInvite(ctx, th); err != nil {
		return s.teamRefuse(ts, closes, r, "team-invite-cancel", "invite "+id, "", err)
	}
	return okData(map[string]any{"id": id, "cancelled": true})
}

// opTeamJoin (newcomer): Arg name; Secret: the invite code (text). It
// stores a new identity pinned to the invite's team, genesis and head (as
// the anchor: the log it accepts must extend that head), with the
// invite's knock key, and sends the join request. It answers the
// fingerprint to read out to the two admins; team-join-wait then waits
// for the admission.
func (s *Server) opTeamJoin(ctx context.Context, r policy.Requester, q *Request) Response {
	var raw []byte
	err := q.withSecret(func() error {
		var err error
		raw, err = inviteFromText(q.Secret)
		return err
	})
	if err != nil {
		return fail(err)
	}
	pr := s.wipe.park(raw)
	defer func() { s.wipe.unpark(pr); secmem.Wipe(raw) }()
	ic, err := unmarshalInviteCode(raw)
	pc := s.wipe.park(ic.Knock, ic.Token[:]) // B1: owned through the prompt and the call
	defer func() { s.wipe.unpark(pc); secmem.Wipe(ic.Knock); secmem.Wipe(ic.Token[:]) }()
	if err != nil {
		return fail(err)
	}
	if ic.Genesis == ([32]byte{}) || ic.TeamID == ([16]byte{}) {
		return fail(fmt.Errorf("%w: the invite code pins no team (no genesis)", ErrBadRequest))
	}
	head, err := proto.UnmarshalCoSigned(ic.Head)
	if err != nil || head.Head.TeamID != ic.TeamID || head.Head.GenesisHash != ic.Genesis || head.Head.Size == 0 {
		return fail(fmt.Errorf("%w: the invite code's head is not of its team", ErrBadRequest))
	}
	if !s.teamClock()().Before(time.Unix(ic.Expires, 0)) {
		return fail(fmt.Errorf("%w: the invite code expired at %s; ask for a new one", ErrExpired,
			time.Unix(ic.Expires, 0).UTC().Format(time.RFC3339)))
	}
	name := q.Args["name"]
	if name == "" {
		return fail(badRequest("name is required"))
	}
	s.lockMu()
	if s.v == nil {
		s.deniedLocked(r, q)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	if _, ok := teamItem(s.v); ok {
		s.mu.Unlock()
		return fail(fmt.Errorf("%w: this vault already holds a team identity", ErrExists))
	}
	v, closes := s.v, s.closes.Load()
	s.touchLocked()
	s.mu.Unlock()
	where := ""
	if ic.Scope != "" {
		where = fmt.Sprintf(", invited to scope %q", ic.Scope)
	}
	if err := s.teamConfirm(ctx, v, r, "team "+ic.TeamName, fmt.Sprintf("join team %q on %q as %q%s", ic.TeamName, ic.Addr, name, where)); err != nil {
		return s.preRefuse(r, "team-join", "team "+ic.TeamName, err)
	}
	id, err := identity.New(ic.TeamID)
	if err != nil {
		return fail(err)
	}
	defer id.Wipe()
	pid := s.wipe.parkFuncs(id.Wipe)
	defer s.wipe.unpark(pid)
	fp := identity.Fingerprint(ic.TeamID, id.Public())
	// Stored and saved first: the join request names this key, and the
	// invite token is spent once it is sent (B2). The invite's knock key
	// is stored as created 0, so the team's key replaces it at the first
	// member sync (N13).
	err = s.joinCommit(closes, nil, func(v *vault.Vault) error {
		if s.wipe.isWiped(pid) || s.wipe.isWiped(pc) {
			return ErrLocked
		}
		if err := newIdentityLocked(v, id, ic.TeamName, ic.Addr, ic.Node, ic.Knock, 0, &ic.Genesis, nil); err != nil {
			return err
		}
		// The joining marker stays until the server took the request: a
		// lock in between leaves an identity team-reset may remove (R35).
		cur, _ := teamItem(v)
		anchor := client.Anchor{Size: head.Head.Size, Root: head.Head.Root}
		if err := putInternal(v, &cur, teamIdentityName, vault.TypeTeamIdentity,
			map[string][]byte{"joining": []byte("1"), "anchor": b64(anchor.Marshal())}); err != nil {
			return err
		}
		return saveVault(v)
	})
	if err != nil {
		return teamFail(err)
	}
	ep := client.Endpoint{Addr: ic.Addr, Node: ed25519.PublicKey(ic.Node), Knock: ic.Knock, Dial: s.teamDial}
	cctx, cancel := s.teamCtx(ctx, closes)
	defer cancel()
	err = client.Join(cctx, ep, id, ic.Token, name)
	if err != nil && s.closes.Load() != closes {
		err = ErrLocked
	}
	if err != nil {
		if !errors.Is(err, ErrLocked) {
			// Undo: the identity was never announced, so a retry with
			// this or another invite starts afresh.
			_ = s.teamUndoJoin(closes, id.Public())
		}
		return teamFail(err)
	}
	pub := id.Public()
	err = s.joinCommit(closes, &pub, func(v *vault.Vault) error {
		e := event(audit.KindTeamJoin, &r)
		e.Item, e.Decision, e.Method = "team "+ic.TeamName, "allow", "team-join: fingerprint "+fp
		if err := s.appendKeyed(e); err != nil {
			return err
		}
		cur, _ := teamItem(v)
		at := []byte(strconv.FormatInt(s.teamClock()().Unix(), 10)) // team-join-wait: is the invite's key still live?
		if err := putInternal(v, &cur, teamIdentityName, vault.TypeTeamIdentity, map[string][]byte{"joined-at": at}, "joining"); err != nil {
			return err
		}
		return saveVault(v)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(map[string]string{"fingerprint": fp, "team": hw.CleanText(ic.TeamName), "scope": hw.CleanText(ic.Scope)})
}

func stMembers(st *teamlog.State) map[[32]byte]teamlog.Member {
	if st == nil {
		return nil
	}
	return st.Members
}

// DefaultJoinPoll is how often team-join-wait asks the server.
const DefaultJoinPoll = 3 * time.Second

// AdmitWindow is how long after a join request an admission may be
// proposed (the server refuses it later): the proposal then completes
// within JoinKeyLife.
const AdmitWindow = 7 * 24 * time.Hour

// JoinKeyLife is how long, from the join request, the server accepts a
// newcomer's invite knock key while it waits for its admission (the
// server's InviteKeyLife.BeforeAdmit: twice the 7-day proposal life).
const JoinKeyLife = 14 * 24 * time.Hour

// MaxJoinWait bounds one team-join-wait.
const MaxJoinWait = 10 * time.Minute

// opTeamJoinWait (newcomer): Arg timeout (seconds; default 30, at most
// 600). It syncs every DefaultJoinPoll until the verified log (replayed
// from the pinned genesis, extending the invite's head, under the witness
// quorum) lists this identity as a member, or the timeout ends; it answers
// whether it was admitted. Before the admission the server refuses the
// sync (the key is no member yet), which is not an error here; a log the
// client refuses (another genesis, a fork) is. Each round is a teamSyncNow
// (no s.mu across I/O); a lock ends the wait at once with "locked". The
// first member sync also takes the team's current knock key (N13).
func (s *Server) opTeamJoinWait(ctx context.Context, r policy.Requester, q *Request) Response {
	wait := 30 * time.Second
	if a := q.Args["timeout"]; a != "" {
		n, err := strconv.Atoi(a)
		if err != nil || n < 0 || n > int(MaxJoinWait/time.Second) {
			return fail(badRequest("timeout: seconds, at most %d", int(MaxJoinWait/time.Second)))
		}
		wait = time.Duration(n) * time.Second
	}
	ts, _, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	me := ts.c.Keys().KeyID()
	fp := identity.Fingerprint(ts.c.TeamID(), ts.c.Keys().Public())
	cctx, cancel := s.teamCtx(ctx, closes)
	defer cancel()
	cctx, stop := context.WithTimeout(cctx, wait)
	defer stop()
	poll := s.teamJoinPoll
	if poll <= 0 {
		poll = DefaultJoinPoll
	}
	// The invite's knock key is live from the join request until the
	// admission, for at most JoinKeyLife (the server's
	// InviteKeyLife.BeforeAdmit): a knock the server ignores meanwhile is
	// this clock (or the server is down), not "not admitted yet".
	keyLive := true
	s.lockMu()
	if s.v != nil {
		if it, ok := teamItem(s.v); ok && it.ID == ts.itemID {
			if f, ok := it.Field("joined-at"); ok {
				if n, err := strconv.ParseInt(string(f.Value), 10, 64); err == nil {
					keyLive = ts.c.Now().Before(time.Unix(n, 0).Add(JoinKeyLife))
				}
			}
		}
	}
	s.mu.Unlock()
	var lastErr string
	for {
		_, err := s.teamSyncNow(cctx, ts, &r)
		if s.closes.Load() != closes || errors.Is(err, ErrLocked) || errors.Is(err, client.ErrLocked) {
			return fail(ErrLocked)
		}
		if errors.Is(err, client.ErrHead) || errors.Is(err, client.ErrNoHead) {
			return teamFail(err) // the log itself is refused: not a wait
		}
		switch {
		case err == nil, errors.Is(err, client.ErrTLSRefused), cctx.Err() != nil:
			// a member now, or not yet (refused at TLS), or the wait ended
		case errors.Is(err, client.ErrUnreachable) && keyLive:
			return teamFail(fmt.Errorf("%w (the invite's knock key is still valid, so this computer's clock is probably off "+
				"from the team server's by more than 90 seconds: fix it and wait again)", err))
		default:
			lastErr = hw.CleanText(err.Error())
		}
		st := ts.c.State()
		if _, member := stMembers(st)[me]; err == nil && member {
			var size uint64
			if h, _ := ts.c.Head(); h != nil {
				size = h.Head.Size
			}
			cerr := s.teamCommit(ts, closes, func(*vault.Vault) error {
				e := event(audit.KindTeamJoin, &r)
				e.Item, e.Decision, e.Action = "team "+hw.CleanText(st.Name), "allow", "admitted"
				e.Method = fmt.Sprintf("team-join-wait: admitted, fingerprint %s, log verified from the pinned genesis to size %d", fp, size)
				return s.appendKeyed(e)
			})
			if cerr != nil {
				return teamFail(cerr)
			}
			return okData(map[string]any{"admitted": true, "fingerprint": fp, "log_size": size})
		}
		select {
		case <-cctx.Done():
			if s.closes.Load() != closes {
				return fail(ErrLocked)
			}
			out := map[string]any{"admitted": false, "fingerprint": fp}
			if lastErr != "" {
				out["last_error"] = lastErr
			}
			if !keyLive {
				out["note"] = "the invite's knock key has lapsed (14 days after the join request with no admission): ask for a new invite"
			}
			return okData(out)
		case <-time.After(poll):
		}
	}
}

// joinCommit re-takes s.mu for team-join: no lock since closes and, with
// pub, the identity item is still the one holding pub. Unlike teamCommit
// it does not need "no session": any team op from a local socket may load
// the new identity in between (B2).
func (s *Server) joinCommit(closes uint64, pub *identity.Public, fn func(v *vault.Vault) error) error {
	s.lockMu()
	defer s.mu.Unlock()
	if s.v == nil || s.closes.Load() != closes {
		return ErrLocked
	}
	if pub != nil {
		it, ok := teamItem(s.v)
		if !ok {
			return errNoTeam
		}
		sign := unb64(reveal(s.v, it, "sign-key"))
		same := len(sign) == ed25519.PrivateKeySize && bytes.Equal(ed25519.PrivateKey(sign).Public().(ed25519.PublicKey), pub.Sign)
		secmem.Wipe(sign)
		if !same {
			return fmt.Errorf("%w: the team identity changed during the join", ErrConflict)
		}
	}
	return fn(s.v)
}

// teamUndoJoin deletes the identity item team-join wrote if it is still
// the one with pub and no session uses it.
func (s *Server) teamUndoJoin(closes uint64, pub identity.Public) error {
	s.lockMu()
	defer s.mu.Unlock()
	if s.v == nil || s.closes.Load() != closes {
		return ErrLocked
	}
	it, ok := teamItem(s.v)
	if !ok {
		return nil
	}
	sign := unb64(reveal(s.v, it, "sign-key"))
	defer secmem.Wipe(sign)
	if len(sign) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.PrivateKey(sign).Public().(ed25519.PublicKey), pub.Sign) {
		return nil
	}
	if s.team != nil {
		s.wipe.unpark(s.team.parked)
		s.team.c.Wipe()
		close(s.team.stop)
		s.team = nil
	}
	if err := s.v.Delete(it.ID); err != nil {
		return err
	}
	return saveVault(s.v)
}

// teamUnfinished says whether v's team identity is unfinished: founding
// due, or a join the server never confirmed. s.mu held.
func teamUnfinished(it vault.Item) (bool, string) {
	if _, ok := it.Field("founding"); ok {
		return true, "founding not finished"
	}
	if _, ok := it.Field("joining"); ok {
		return true, "join not completed"
	}
	return false, "active member"
}

// teamUnfinishedLocked is teamUnfinished, except that a join the loaded
// session's verified log already admitted is active. s.mu held.
func (s *Server) teamUnfinishedLocked(it vault.Item) (bool, string) {
	unfinished, state := teamUnfinished(it)
	if _, joining := it.Field("joining"); joining && s.team != nil && s.team.itemID == it.ID {
		if _, _, ok := s.team.c.Member(wire.KeyID(s.team.c.Keys().Public().Sign)); ok {
			return false, "active member"
		}
	}
	return unfinished, state
}

// opTeamReset (R35) removes this vault's team identity and its cached
// grants. Without abandon=1 only an unfinished identity (founding due, or
// a join not completed); abandon=1 also removes an active member identity,
// after a prompt that warns so. Presence prompt; keyed audit before the
// delete.
//
// For a "joining" identity the op first syncs, before the prompt and
// bounded by 2*client.RequestTimeout, to check whether the verified log
// admitted the member. If the log shows it, or the check cannot complete
// (load or sync error: the server unreachable, or the join not admitted,
// which the server does not tell apart), the identity counts as possibly
// active: abandon=1 and the ABANDON prompt are needed.
func (s *Server) opTeamReset(ctx context.Context, r policy.Requester, q *Request) Response {
	abandon := q.Args["abandon"] == "1"
	checked := true
	s.lockMu()
	var ts *teamSession
	joining := false
	if s.v != nil && !s.v.Wiped() {
		if it, ok := teamItem(s.v); ok {
			if _, joining = it.Field("joining"); joining {
				var lerr error
				ts, lerr = s.loadTeamLocked()
				checked = lerr == nil
			}
		}
	}
	s.mu.Unlock()
	if ts != nil {
		sctx, cancel := context.WithTimeout(ctx, 2*client.RequestTimeout)
		_, serr := s.teamSyncNow(sctx, ts, &r)
		cancel()
		checked = serr == nil
	}
	s.lockMu()
	closes := s.closes.Load()
	if s.v == nil || s.v.Wiped() {
		s.deniedLocked(r, q)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	it, ok := teamItem(s.v)
	if !ok {
		s.mu.Unlock()
		return fail(errNoTeam)
	}
	unfinished, state := s.teamUnfinishedLocked(it)
	if _, stillJoining := it.Field("joining"); unfinished && stillJoining && (!joining || !checked) {
		unfinished, state = false, "admission could not be checked"
	}
	name := hw.CleanText(string(reveal(s.v, it, "team-name")))
	grants := 0
	for _, gi := range s.v.Items() {
		if gi.Type == vault.TypeTeamGrant {
			grants++
		}
	}
	v, itemID := s.v, it.ID
	s.touchLocked()
	s.mu.Unlock()
	if !unfinished && !abandon {
		if state != "active member" {
			return fail(fmt.Errorf("%w: the team identity's admission could not be checked (server unreachable, or the join not admitted yet); abandon=1 removes it", ErrExists))
		}
		return fail(fmt.Errorf("%w: this vault holds an active team identity; abandon=1 removes it", ErrExists))
	}
	reason := fmt.Sprintf("reset: delete this vault's unfinished identity for team %q (%s) and %d cached grants", name, state, grants)
	action := "reset"
	if !unfinished {
		action = "abandon"
		what := "this device's ACTIVE member identity"
		if state != "active member" {
			what = "this device's identity, which may be an ACTIVE member (admission could not be checked),"
		}
		reason = fmt.Sprintf("ABANDON team %q: delete %s and %d cached grants. "+
			"This cannot be undone: the keys are gone, the team still lists you until an admin removes you, "+
			"and rejoining needs a new invite", name, what, grants)
	}
	label := "team " + name
	if err := s.teamConfirm(ctx, v, r, label, reason); err != nil {
		return s.preRefuse(r, "team-reset", label, err)
	}
	s.lockMu()
	defer s.mu.Unlock()
	if s.v == nil || s.v.Wiped() || s.closes.Load() != closes {
		return fail(ErrLocked)
	}
	cur, ok := teamItem(s.v)
	if !ok || cur.ID != itemID {
		return fail(fmt.Errorf("%w: the team identity changed during the prompt", ErrConflict))
	}
	if now, _ := s.teamUnfinishedLocked(cur); action == "reset" && !now {
		return fail(fmt.Errorf("%w: the team identity changed during the prompt", ErrConflict))
	}
	e := event(audit.KindTeamReset, &r)
	e.Item, e.Decision, e.Action, e.Method = label, "allow", action, fmt.Sprintf("team-reset: %s, %d cached grants", state, grants)
	if err := s.appendKeyed(e); err != nil {
		return fail(err)
	}
	if s.team != nil {
		s.wipe.unpark(s.team.parked)
		s.team.c.Wipe()
		close(s.team.stop)
		s.team = nil
	}
	for _, gi := range s.v.Items() {
		if gi.Type == vault.TypeTeamGrant {
			if err := s.v.Delete(gi.ID); err != nil {
				return fail(err)
			}
		}
	}
	if err := s.v.Delete(cur.ID); err != nil {
		return fail(err)
	}
	if err := saveVault(s.v); err != nil {
		return fail(err)
	}
	return okData(map[string]string{"reset": action})
}

// JoinInfo describes a join request waiting in the inbox.
type JoinInfo struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"` // self-asserted
	Fingerprint string    `json:"fingerprint"`
	Time        time.Time `json:"time"`
	Scope       string    `json:"scope,omitempty"`      // the scope the invite names
	InvitedBy   string    `json:"invited_by,omitempty"` // the admin who signed the invite
}

func joinID(b []byte) string { h := wire.KeyID(b); return hex.EncodeToString(h[:8]) }

// opTeamAdmitList lists the join requests in the inbox, with the scope
// and the inviting admin from the signed invite approval each carries.
func (s *Server) opTeamAdmitList(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	out := []JoinInfo{}
	for _, b := range ts.c.Inbox().Joins {
		ji, err := ts.c.DescribeJoin(b)
		if ji.Name == "" {
			continue // undecodable
		}
		info := JoinInfo{ID: joinID(b), Name: hw.CleanText(ji.Name), Fingerprint: identity.Fingerprint(ts.c.TeamID(), ji.Public),
			Time: ji.Time, Scope: hw.CleanText(ji.Scope), InvitedBy: hw.CleanText(ji.InviterName)}
		if err != nil {
			info.InvitedBy = "(invite NOT verified: team-admit refuses it)"
		}
		out = append(out, info)
	}
	return okData(out)
}

// normFingerprint is a fingerprint as typed: letters and digits only,
// upper case (the newcomer reads it out; dashes, spaces and case do not
// matter).
func normFingerprint(f string) string {
	var b strings.Builder
	for _, c := range strings.ToUpper(f) {
		if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// opTeamAdmit (an admin of the newcomer's scope): Args join (an id from
// team-admit-list), fingerprint (typed by this admin as the newcomer reads
// it out, in person or on a video call where they see each other), scope
// (default and only allowed value when the invite names one: the
// invite's).
//
// Spec §9.2, builder check Q2: each of the two admins compares the
// fingerprint themselves. The fingerprint typed must equal the one
// computed from the request's key, or the op refuses before any prompt
// and signs nothing. The match is this admin's comparison, recorded as
// "compared by this admin at T" twice before any signature is sent (B3):
// in the keyed local audit and as a signed audit event on the server
// (PostAudit, beside the entry). Then, after a presence prompt, the first
// admin proposes the MemberAdd (its signature alone, pending 7 days); the
// second admin, by this same op, adds its signature, and the server
// appends the entry with the two. The proposer cannot be the second
// signer, and team-cosign does not co-sign admissions.
func (s *Server) opTeamAdmit(ctx context.Context, r policy.Requester, q *Request) Response {
	typed := normFingerprint(q.Args["fingerprint"])
	if typed == "" {
		return fail(badRequest("fingerprint is required: type the one the newcomer reads out to you"))
	}
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	// The current log and inbox: a co-signer signs on the head the
	// proposal was built on.
	if _, err := s.teamSyncNow(ctx, ts, &r); err != nil {
		return s.teamRefuse(ts, closes, r, "team-admit", "", "", err)
	}
	var jb []byte
	for _, b := range ts.c.Inbox().Joins {
		if joinID(b) == q.Args["join"] {
			jb = b
		}
	}
	if jb == nil {
		return fail(fmt.Errorf("%w: no such join request", ErrNotFound))
	}
	ji, err := ts.c.DescribeJoin(jb)
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-admit", hw.CleanText(ji.Name), "", fmt.Errorf("%w: %v", client.ErrRefused, err))
	}
	name := hw.CleanText(ji.Name)
	teamID := ts.c.TeamID()
	fp := identity.Fingerprint(teamID, ji.Public)
	if typed != normFingerprint(fp) {
		return s.teamRefuse(ts, closes, r, "team-admit", name, "", fmt.Errorf("%w: the fingerprint typed does not match the newcomer's; "+
			"nothing was signed (compare it again with them, in person or on a video call)", ErrBadRequest))
	}
	scope := ji.Scope
	if a := q.Args["scope"]; a != "" {
		if ji.Scope != "" && a != ji.Scope {
			return fail(badRequest("the invite names scope %q", ji.Scope))
		}
		scope = a
	}
	if scope == "" {
		return fail(badRequest("scope is required (the invite names none)"))
	}
	st := ts.c.State()
	me := ts.c.Keys().KeyID()
	kid := wire.KeyID(ji.Public.Sign)
	if _, ok := st.Members[kid]; ok {
		return fail(fmt.Errorf("%w: %q (fingerprint %s) is already a member", ErrExists, name, fp))
	}
	ps, err := ts.c.Pending(ctx)
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-admit", name, "", err)
	}
	var pc *client.PendingChange
	var ma teamlog.MemberAdd
	// Another admin's proposal for this key first: with two (proposed at
	// once), this admin co-signs the other's rather than being told it
	// signed already.
	for i := range ps {
		var m teamlog.MemberAdd
		if ps[i].Entry.Kind == teamlog.KindMemberAdd && m.Unmarshal(ps[i].Entry.Body) == nil && m.Member.Sign.Equal(ji.Public.Sign) &&
			(pc == nil || pc.Proposer == me) {
			pc, ma = &ps[i], m
		}
	}
	if pc == nil && !ts.c.Now().Before(ji.Time.Add(AdmitWindow)) {
		return s.teamRefuse(ts, closes, r, "team-admit", name, "", fmt.Errorf("%w: the join request is from %s, more than 7 days ago: "+
			"an admission proposed now could not complete while the newcomer can still reach the server; ask them for a new invite",
			client.ErrExpired, ji.Time.UTC().Format(time.RFC3339)))
	}
	step := "propose"
	if pc != nil {
		step = "co-sign"
		switch {
		case pc.Proposer == me:
			return s.teamRefuse(ts, closes, r, "team-admit", name, "", fmt.Errorf("%w: you already signed this admission; "+
				"a second admin must compare the fingerprint and admit", client.ErrSameAdmin))
		case !bytes.Equal(ma.Member.Marshal(), ji.Public.Marshal()) || ma.Name != ji.Name || ma.Scope != scope:
			return s.teamRefuse(ts, closes, r, "team-admit", name, "", fmt.Errorf("%w: the pending admission (%s) is not this join request "+
				"to scope %q", client.ErrRefused, hw.CleanText(pc.Desc), scope))
		}
		if err := ts.c.CheckCoSign(*pc); err != nil {
			return s.teamRefuse(ts, closes, r, "team-admit", name, "", err)
		}
	}
	reason := fmt.Sprintf("%s admitting FINGERPRINT %s (which you compared with them), who claims to be %q, to scope %q; invited by %q",
		step, fp, name, scope, hw.CleanText(ji.InviterName))
	if pc != nil {
		reason += fmt.Sprintf("; proposed by %q", hw.CleanText(ts.c.MemberName(pc.Proposer)))
	}
	details := []string{"newcomer's fingerprint: " + fp + " (compare it in full with the one they read out to you)",
		"step: " + step + " the admission", fmt.Sprintf("scope: %q", scope),
		fmt.Sprintf("newcomer's name: %q", name), fmt.Sprintf("invited by: %q", ji.InviterName)}
	if pc != nil {
		details = append(details, fmt.Sprintf("proposed by: %q", ts.c.MemberName(pc.Proposer)))
	}
	if err := s.teamConfirm(ctx, v, r, "team member, fingerprint "+fp, reason, details...); err != nil {
		return s.teamRefuse(ts, closes, r, "team-admit", name, "", err)
	}
	at := ts.c.Now().UTC()
	record := fmt.Sprintf("compared fingerprint %s of key %x (claims %q, scope %q) at %s; %s", fp, kid[:8], name, scope,
		at.Format(time.RFC3339), step)
	// B3: the comparison is on record, here and on the server, before the
	// signature is sent.
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		e := event(audit.KindTeamAdmit, &r)
		e.Item, e.Decision, e.Action, e.Method = name, "allow", "admit", "team-admit: "+record
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	if err := ts.c.PostAudit(ctx, client.AuditEvent{Kind: audit.KindTeamAdmit, Time: at.Unix(), Detail: record}); err != nil {
		return s.teamRefuse(ts, closes, r, "team-admit", name, "", fmt.Errorf("the comparison could not be recorded on the server; nothing was signed: %w", err))
	}
	if pc != nil {
		res, err := ts.c.CoSign(ctx, *pc)
		if err != nil {
			return s.teamRefuse(ts, closes, r, "team-admit", name, "", fmt.Errorf("co-signature not appended: %w", err))
		}
		if res.Index == 0 { // an admission needs 2 signatures: never pending after a co-sign
			return s.teamRefuse(ts, closes, r, "team-admit", name, "", fmt.Errorf("%w: the server kept the admission pending "+
				"(%d of %d signatures)", client.ErrRefused, res.Have, res.Need))
		}
		return okData(map[string]any{"step": "admitted", "log_entry": res.Index, "fingerprint": fp})
	}
	pub := ji.Public
	nc, err := ts.c.Propose(ctx, teamlog.KindMemberAdd, func(h teamlog.Header) []byte {
		return teamlog.MemberAdd{Header: h, Member: pub, Name: ji.Name, Scope: scope}.Marshal()
	})
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-admit", name, "", err)
	}
	return okData(map[string]any{"step": "proposed", "id": hex.EncodeToString(nc.ID[:]), "change": hw.CleanText(nc.Desc), "fingerprint": fp})
}

// ---- governance ----

// PendingInfo describes a proposed change waiting for co-signatures:
// Signed names who signed so far (in key-id order, the proposer
// included), Have how many, and Need how many the change needs on the
// verified state (0: the rules refuse it there; PF3-1).
type PendingInfo struct {
	ID       string    `json:"id"`
	Change   string    `json:"change"`
	Proposer string    `json:"proposer,omitempty"`
	Expires  time.Time `json:"expires,omitempty"`
	Signed   []string  `json:"signed,omitempty"`
	Have     int       `json:"have,omitempty"`
	Need     int       `json:"need,omitempty"`
}

// memberKey resolves a member argument: a name in the directory or a hex
// key id.
func memberKey(st *teamlog.State, arg string) ([32]byte, bool) {
	if b, err := hex.DecodeString(arg); err == nil && len(b) == 32 {
		return [32]byte(b), true
	}
	for id, m := range st.Members {
		if strings.EqualFold(m.Name, arg) {
			return id, true
		}
	}
	return [32]byte{}, false
}

// groupIDArg parses a new group's id (Arg id, PF3-2): 32 hex digits, not
// all zero, drawn by the CLI once so that team-preview and the real run
// propose the same entry (an id drawn here would differ between them).
func groupIDArg(a string) ([16]byte, error) {
	b, err := hex.DecodeString(a)
	if err != nil || len(b) != 16 || [16]byte(b) == ([16]byte{}) {
		return [16]byte{}, badRequest("id: the new group's id, 32 hex digits, not all zero (the CLI draws it)")
	}
	return [16]byte(b), nil
}

// groupArg finds the live group named name (case-insensitively) in scope
// on st.
func groupArg(st *teamlog.State, scope, name string) (teamlog.Group, error) {
	if name == "" {
		return teamlog.Group{}, badRequest("group: a group name")
	}
	g, ok := st.GroupByName(scope, name)
	if !ok {
		return teamlog.Group{}, fmt.Errorf("%w: no group %q in scope %q", ErrNotFound, hw.CleanText(name), hw.CleanText(scope))
	}
	return g, nil
}

// splitList splits a comma-separated list, trimmed, empty elements left out.
func splitList(a string) []string {
	var out []string
	for _, v := range strings.Split(a, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// groupMemberArgs resolves Args add and remove (comma-separated member
// names or key ids, memberKey) into the sorted, duplicate-free key lists
// of a GroupMembers entry. More than teamlog.MaxGroupBatch names in all is
// refused before any is resolved: GroupMembers.Marshal panics over the
// cap, so no input may reach it.
func groupMemberArgs(st *teamlog.State, addArg, removeArg string) (add, remove [][32]byte, err error) {
	adds, removes := splitList(addArg), splitList(removeArg)
	if n := len(adds) + len(removes); n > teamlog.MaxGroupBatch {
		return nil, nil, badRequest("add, remove: %d members in one change, at most %d; split the list", n, teamlog.MaxGroupBatch)
	}
	if len(adds)+len(removes) == 0 {
		return nil, nil, badRequest("add or remove: comma-separated member names or key ids")
	}
	resolve := func(l []string) ([][32]byte, error) {
		var out [][32]byte
		for _, a := range l {
			k, ok := memberKey(st, a)
			if !ok {
				return nil, fmt.Errorf("%w: no member %q", ErrNotFound, hw.CleanText(a))
			}
			out = append(out, k)
		}
		slices.SortFunc(out, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
		return slices.Compact(out), nil
	}
	if add, err = resolve(adds); err != nil {
		return nil, nil, err
	}
	if remove, err = resolve(removes); err != nil {
		return nil, nil, err
	}
	return add, remove, nil
}

// opTeamPropose (admins): Args change (scope-create, scope-delete,
// member-remove, scope-admin-add, scope-admin-remove, team-admin-add,
// team-admin-remove, policy-set, group-create, group-delete,
// group-members, emergency-stop, emergency-resume), scope, member; for
// policy-set also tier, k, ceiling and reason-required (policyArgs); for
// group-create group (the name) and id (groupIDArg); for group-delete
// group; for group-members group, add and remove (groupMemberArgs).
// Every value a build closes over is resolved
// once, before the first build. The log's rules are run on the verified
// state first (teamlog.CheckProposal: a change they refuse, such as a
// tombstoned group id, is refused without a prompt), then presence, then
// the entry is posted as pending (7 days) for the other admins. The
// emergency stop and its undoing need security keys (P6-1): the log's
// rules refuse them, so they are refused here before any prompt.
func (s *Server) opTeamPropose(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	scope := q.Args["scope"]
	var key [32]byte
	if m := q.Args["member"]; m != "" {
		var ok bool
		if key, ok = memberKey(st, m); !ok {
			return fail(fmt.Errorf("%w: no such member", ErrNotFound))
		}
	}
	var kind teamlog.Kind
	var build func(h teamlog.Header) []byte
	switch q.Args["change"] {
	case "scope-create", "scope-delete":
		kind = teamlog.KindScopeCreate
		if q.Args["change"] == "scope-delete" {
			kind = teamlog.KindScopeDelete
		}
		build = func(h teamlog.Header) []byte { return teamlog.ScopeChange{Header: h, Scope: scope}.Marshal() }
	case "member-remove":
		kind = teamlog.KindMemberRemove
		build = func(h teamlog.Header) []byte {
			return teamlog.MemberRemove{Header: h, Key: key, Scope: scope}.Marshal()
		}
	case "scope-admin-add", "scope-admin-remove":
		kind = teamlog.KindScopeAdminAdd
		if q.Args["change"] == "scope-admin-remove" {
			kind = teamlog.KindScopeAdminRemove
		}
		build = func(h teamlog.Header) []byte {
			return teamlog.ScopeAdminChange{Header: h, Scope: scope, Key: key}.Marshal()
		}
	case "team-admin-add", "team-admin-remove":
		kind = teamlog.KindTeamAdminAdd
		if q.Args["change"] == "team-admin-remove" {
			kind = teamlog.KindTeamAdminRemove
		}
		build = func(h teamlog.Header) []byte { return teamlog.TeamAdminChange{Header: h, Key: key}.Marshal() }
	case "policy-set":
		ps, err := policyArgs(st, q.Args)
		if err != nil {
			return fail(err)
		}
		kind = teamlog.KindPolicySet
		build = func(h teamlog.Header) []byte { ps.Header = h; return ps.Marshal() }
	case "group-create":
		id, err := groupIDArg(q.Args["id"])
		if err != nil {
			return fail(err)
		}
		name := q.Args["group"]
		if name == "" {
			return fail(badRequest("group: the new group's name"))
		}
		kind = teamlog.KindGroupCreate
		build = func(h teamlog.Header) []byte {
			return teamlog.GroupCreate{Header: h, GroupID: id, Scope: scope, Name: name}.Marshal()
		}
	case "group-delete":
		g, err := groupArg(st, scope, q.Args["group"])
		if err != nil {
			return fail(err)
		}
		kind = teamlog.KindGroupDelete
		build = func(h teamlog.Header) []byte { return teamlog.GroupDelete{Header: h, GroupID: g.ID}.Marshal() }
	case "group-members":
		g, err := groupArg(st, scope, q.Args["group"])
		if err != nil {
			return fail(err)
		}
		add, remove, err := groupMemberArgs(st, q.Args["add"], q.Args["remove"])
		if err != nil {
			return fail(err)
		}
		kind = teamlog.KindGroupMembers
		build = func(h teamlog.Header) []byte {
			return teamlog.GroupMembers{Header: h, GroupID: g.ID, Add: add, Remove: remove}.Marshal()
		}
	case "emergency-stop", "emergency-resume":
		kind = teamlog.KindEmergencyStop
		if q.Args["change"] == "emergency-resume" {
			kind = teamlog.KindEmergencyResume
		}
		build = func(h teamlog.Header) []byte { return teamlog.EmergencyStop{Header: h}.Marshal() }
	default:
		return fail(badRequest("change: scope-create, scope-delete, member-remove, scope-admin-add, scope-admin-remove, team-admin-add, " +
			"team-admin-remove, policy-set, group-create, group-delete, group-members, emergency-stop or emergency-resume"))
	}
	desc := ts.c.Describe(st, teamlog.Entry{Kind: kind, Body: build(teamlog.Header{})})
	// Final review I-3: the log's rules run on the verified state before
	// the prompt (CPU only), so a change they refuse (a policy weakening,
	// a policy out of range, a removal that would leave a tier with fewer
	// than k admins) gets no prompt, no "allow" record and is not sent.
	me := ts.c.Keys().KeyID()
	if err := teamlog.CheckProposal(st, kind, build(teamlog.Header{TeamID: st.TeamID, Seq: st.Seq, Prev: st.LastHash, Proposer: me})); err != nil {
		return s.teamRefuse(ts, closes, r, "team-propose", desc, "", fmt.Errorf("%w: %v", client.ErrRefused, err))
	}
	fields := ts.c.DescribeFields(st, teamlog.Entry{Kind: kind, Body: build(teamlog.Header{})})
	if err := s.teamConfirm(ctx, v, r, "team "+st.Name, "propose: "+desc, append(fields, "in words: "+desc)...); err != nil {
		return s.teamRefuse(ts, closes, r, "team-propose", desc, "", err)
	}
	pc, err := ts.c.Propose(ctx, kind, build)
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-propose", desc, "", err)
	}
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		e := event(audit.KindTeamLog, &r)
		e.Item, e.Decision, e.Method, e.Action = pc.Desc, "allow", "team-propose "+hex.EncodeToString(pc.ID[:8]), "propose"
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(PendingInfo{ID: hex.EncodeToString(pc.ID[:]), Change: pc.Desc, Signed: []string{hw.CleanText(ts.c.MemberName(pc.Proposer))},
		Have: 1, Need: pc.Need})
}

// opTeamPending lists the proposals waiting.
func (s *Server) opTeamPending(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	ps, err := ts.c.Pending(ctx)
	if err != nil {
		return teamFail(err)
	}
	out := []PendingInfo{}
	for _, p := range ps {
		var signed []string
		for _, id := range p.Signers {
			signed = append(signed, hw.CleanText(ts.c.MemberName(id)))
		}
		out = append(out, PendingInfo{ID: hex.EncodeToString(p.ID[:]), Change: hw.CleanText(p.Desc), Proposer: hw.CleanText(ts.c.MemberName(p.Proposer)),
			Expires: time.Unix(p.Expires, 0).UTC(), Signed: signed, Have: len(p.Signers), Need: p.Need})
	}
	return okData(out)
}

// signatureLines are a co-sign's details on the signatures (PF3-1): how
// many there will be with this admin's of how many the change needs (on
// the verified state), then each signer's fingerprint on a line of its
// own, in key-id order. names are the signers' names, quoted, for the end
// of the details (chosen text after every checked value).
func signatureLines(ts *teamSession, st *teamlog.State, pc client.PendingChange) (lines, names []string) {
	lines = []string{fmt.Sprintf("signatures: %d of %d with yours", len(pc.Signers)+1, pc.Need)}
	for _, id := range pc.Signers {
		fp := fmt.Sprintf("key id %x (not a member known here)", id[:])
		if m, ok := st.Members[id]; ok {
			fp = identity.Fingerprint(st.TeamID, m.Public)
		}
		lines = append(lines, "signed by: "+fp)
		names = append(names, fmt.Sprintf("name of signer %s: %q", fp, ts.c.MemberName(id)))
	}
	return lines, names
}

// opTeamCosign (another admin): Arg id. The decoded change is the presence
// prompt's reason (the OS prompt shows its first hw.PromptReasonMax
// characters; team cosign prints it whole first); the client refuses its
// own proposal, one this admin signed already, an expired one, and one
// teamlog.Apply refuses for anything but too few signers. The details
// start with the signatures so far and the count needed (PF3-1), so a
// co-signature that lands between team-preview and the run changes the
// digest (ErrConflict). Data: applied (the entry is in the log, at
// log_entry), have and need (the signatures now, of those needed).
func (s *Server) opTeamCosign(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	if _, err := s.teamSyncNow(ctx, ts, &r); err != nil {
		return s.teamRefuse(ts, closes, r, "team-cosign", "", "", err)
	}
	ps, err := ts.c.Pending(ctx)
	if err != nil {
		return teamFail(err)
	}
	var pc *client.PendingChange
	for i := range ps {
		if hex.EncodeToString(ps[i].ID[:]) == q.Args["id"] {
			pc = &ps[i]
		}
	}
	if pc == nil {
		return s.teamRefuse(ts, closes, r, "team-cosign", q.Args["id"], "",
			fmt.Errorf("%w: no such pending change (expired, or the log moved)", client.ErrExpired))
	}
	if pc.Entry.Kind == teamlog.KindMemberAdd {
		// Builder check Q2: no signing on someone else's comparison.
		return s.teamRefuse(ts, closes, r, "team-cosign", pc.Desc, "", badRequest("an admission is co-signed with team-admit, "+
			"typing the fingerprint the newcomer reads out to you"))
	}
	if err := ts.c.CheckCoSign(*pc); err != nil {
		return s.teamRefuse(ts, closes, r, "team-cosign", pc.Desc, "", err)
	}
	reason := fmt.Sprintf("co-sign: %s (proposed by %q)", pc.Desc, ts.c.MemberName(pc.Proposer))
	st := ts.c.State()
	fields, names := signatureLines(ts, st, *pc)
	fields = append(fields, ts.c.DescribeFields(st, pc.Entry)...)
	fields = append(fields, "expires: "+time.Unix(pc.Expires, 0).UTC().Format(time.RFC3339),
		fmt.Sprintf("proposed by: %q", ts.c.MemberName(pc.Proposer)), "in words: "+pc.Desc)
	fields = append(fields, names...)
	if err := s.teamConfirm(ctx, v, r, "team change", reason, fields...); err != nil {
		return s.teamRefuse(ts, closes, r, "team-cosign", pc.Desc, "", err)
	}
	// B3: the co-signature is on record before the server sees it.
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		e := event(audit.KindTeamLog, &r)
		e.Item, e.Decision, e.Method, e.Action = hw.CleanText(pc.Desc), "allow", fmt.Sprintf("team-cosign %x", pc.ID[:8]), "cosign"
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	res, err := ts.c.CoSign(ctx, *pc)
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-cosign", pc.Desc, "", fmt.Errorf("co-signature not appended: %w", err))
	}
	return okData(map[string]any{"applied": res.Index != 0, "have": res.Have, "need": res.Need, "log_entry": res.Index})
}

// ---- approval policy (§6.5) ----

// policyTier parses a tier argument: standard or sensitive (top is not
// implemented in this version).
func policyTier(a string) (items.Tier, error) {
	switch a {
	case "standard":
		return items.TierStandard, nil
	case "sensitive":
		return items.TierSensitive, nil
	}
	return 0, badRequest("tier: standard or sensitive")
}

// effectiveCeiling is the grant ceiling in seconds of (scope, tier) on st
// as items applies it (0: until revoked; sensitive is capped at 7 days).
func effectiveCeiling(st *teamlog.State, scope string, tier items.Tier) uint64 {
	c := st.Policy(scope, uint8(tier)).Ceiling
	if tier == items.TierSensitive && (c == 0 || c > teamlog.SensitiveMaxCeiling) {
		c = teamlog.SensitiveMaxCeiling
	}
	return c
}

// ceilingArg says a ceiling as the ceiling argument takes it:
// "until-revoked" for 0, else a Go duration.
func ceilingArg(sec uint64) string {
	if sec == 0 {
		return "until-revoked"
	}
	return (time.Duration(sec) * time.Second).String()
}

// policyArgs builds a policy-set entry from Args scope, tier (standard or
// sensitive), k, ceiling (a Go duration of whole seconds, or
// "until-revoked") and reason-required ("1"). A field left out keeps the
// effective policy's value. CPU only; the log's rule decides the rest
// (strengthening only, k ≤ N−1, the ceiling's range), which
// opTeamPropose checks with teamlog.CheckProposal before its prompt.
func policyArgs(st *teamlog.State, a map[string]string) (teamlog.PolicySet, error) {
	scope := a["scope"]
	if _, ok := st.Scopes[scope]; !ok {
		return teamlog.PolicySet{}, fmt.Errorf("%w: no scope %q", ErrNotFound, hw.CleanText(scope))
	}
	tier, err := policyTier(a["tier"])
	if err != nil {
		return teamlog.PolicySet{}, err
	}
	cur := st.Policy(scope, uint8(tier))
	ps := teamlog.PolicySet{Scope: scope, Tier: uint8(tier), K: cur.K, Ceiling: cur.Ceiling, ReasonRequired: cur.ReasonRequired}
	if k := a["k"]; k != "" {
		n, err := strconv.ParseUint(k, 10, 8)
		if err != nil || n == 0 {
			return ps, badRequest("k: a number of approving admins, at least 1")
		}
		ps.K = uint8(n)
	}
	switch c := a["ceiling"]; c {
	case "":
	case "until-revoked":
		ps.Ceiling = 0
	default:
		d, err := time.ParseDuration(c)
		if err != nil || d < time.Second || d%time.Second != 0 {
			return ps, badRequest("ceiling: a duration in whole seconds (e.g. 24h), or until-revoked")
		}
		ps.Ceiling = uint64(d / time.Second)
	}
	switch a["reason-required"] {
	case "":
	case "1":
		ps.ReasonRequired = true
	default:
		return ps, badRequest("reason-required: 1, or leave it out")
	}
	if (teamlog.Policy{K: ps.K, Ceiling: ps.Ceiling, ReasonRequired: ps.ReasonRequired}) == cur {
		return ps, badRequest("the policy of scope %q, tier %s is that already", hw.CleanText(scope), tierName(tier))
	}
	return ps, nil
}

// PolicyInfo is the effective approval policy of one (scope, tier).
// Ceiling is a Go duration, or "until-revoked". Admins is the scope's
// admin count N; Stuck: fewer than k+1 admins, so no new grants (P2-7).
type PolicyInfo struct {
	Scope          string `json:"scope"`
	Tier           string `json:"tier"`
	K              int    `json:"k"`
	Ceiling        string `json:"ceiling"`
	ReasonRequired bool   `json:"reason_required,omitempty"`
	Admins         int    `json:"admins"`
	Stuck          bool   `json:"stuck,omitempty"`
}

// opTeamPolicy lists the effective policies of the standard and sensitive
// tiers of every scope, or of Arg scope, on the verified state (no I/O).
func (s *Server) opTeamPolicy(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	scopes := slices.Sorted(maps.Keys(st.Scopes))
	if sc, ok := q.Args["scope"]; ok && sc != "" {
		if _, ok := st.Scopes[sc]; !ok {
			return fail(fmt.Errorf("%w: no scope %q", ErrNotFound, hw.CleanText(sc)))
		}
		scopes = []string{sc}
	}
	out := []PolicyInfo{}
	for _, sc := range scopes {
		for _, tier := range []items.Tier{items.TierStandard, items.TierSensitive} {
			p := st.Policy(sc, uint8(tier))
			out = append(out, PolicyInfo{Scope: hw.CleanText(sc), Tier: tierName(tier), K: int(p.K), Ceiling: ceilingArg(effectiveCeiling(st, sc, tier)),
				ReasonRequired: p.ReasonRequired, Admins: len(st.ScopeAdmins(sc)), Stuck: !st.Approvable(sc, uint8(tier))})
		}
	}
	return okData(out)
}

// ---- access ----

// parseItemID parses a team item id (hex).
func parseItemID(s string) ([16]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		return [16]byte{}, badRequest("item: a team item id (32 hex digits)")
	}
	return [16]byte(b), nil
}

// itemLabel names a team item in prompts and the audit log.
func itemLabel(ts *teamSession, id [16]byte, scope string) string {
	name := ts.c.Names()[id]
	if name == "" {
		name = "(name not known here)"
	}
	return fmt.Sprintf("%s [team item %x, scope %s]", name, id[:8], scope)
}

// groupLabel names a group as listings and the audit show it:
// "scope/name" on st (a deleted group's too), "" for the zero group, else
// its id.
func groupLabel(st *teamlog.State, id [16]byte) string {
	if id == ([16]byte{}) {
		return ""
	}
	if st != nil {
		if g, ok := st.Groups[id]; ok {
			return hw.CleanText(g.Scope + "/" + g.Name)
		}
	}
	return hex.EncodeToString(id[:])
}

// opTeamRequest: Args item, duration, reason, group (optional: the name of
// a group of the item's scope this member is in; the grant is then the
// group's, P3-6). No presence prompt (the approval is the gate), so no
// preview either (PF3-9).
func (s *Server) opTeamRequest(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	item, err := parseItemID(q.Args["item"])
	if err != nil {
		return fail(err)
	}
	want, err := time.ParseDuration(q.Args["duration"])
	if err != nil || want <= 0 {
		return fail(badRequest("duration: e.g. 1h"))
	}
	var group [16]byte
	if name := q.Args["group"]; name != "" {
		// The group is named in the item's scope: its verified version
		// says which (the server and the approver refuse another scope's).
		ver, err := ts.c.Version(ctx, item)
		if err != nil {
			return s.teamRefuse(ts, closes, r, "team-request", "", hex.EncodeToString(item[:]), err)
		}
		g, err := groupArg(ts.c.State(), ver.Scope, name)
		if err != nil {
			return fail(err)
		}
		group = g.ID
	}
	rid, err := ts.c.Request(ctx, item, group, want, q.Args["reason"])
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-request", "", hex.EncodeToString(item[:]), err)
	}
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		e := event(audit.KindTeamRequest, &r)
		e.Item, e.ItemID, e.Decision, e.Method = itemLabel(ts, item, ""), hex.EncodeToString(item[:]), "allow",
			fmt.Sprintf("team-request %x for %s", rid[:8], want)
		if group != ([16]byte{}) {
			e.Method += fmt.Sprintf(" for group %s (%x)", groupLabel(ts.c.State(), group), group[:])
		}
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(map[string]string{"request": hex.EncodeToString(rid[:])})
}

// RequestInfo describes an access request waiting for an admin: one in the
// inbox, or one whose pending grant (PendingGrants) this admin can join
// although its inbox does not hold the request.
type RequestInfo struct {
	ID          string `json:"id"`
	Item        string `json:"item"`
	Name        string `json:"name,omitempty"` // the item's name, when known here
	Requester   string `json:"requester"`
	Fingerprint string `json:"fingerprint"`
	Want        string `json:"want"`
	Reason      string `json:"reason,omitempty"`
	// Approvals is how many approvals a pending grant on the request has
	// (0: none yet), of Need (P2-5), by Approvers (their names).
	Approvals int      `json:"approvals,omitempty"`
	Need      int      `json:"need,omitempty"`
	Approvers []string `json:"approvers,omitempty"`
	// Mine: this admin approved the pending grant already; it waits for
	// another admin (team-approve refuses this admin's second approval).
	Mine bool `json:"mine,omitempty"`
	// Group is the group the request is for, "scope/name" ("" for the
	// requester alone).
	Group string `json:"group,omitempty"`
}

// pendingInfo fills info's approval fields from the pending grant p.
func pendingInfo(ts *teamSession, info *RequestInfo, p client.PendingGrant) {
	info.Approvals, info.Need, info.Mine = len(p.Approvals), p.Need, p.Mine
	for _, a := range p.Approvals {
		info.Approvers = append(info.Approvers, hw.CleanText(ts.c.MemberName(a.Approver)))
	}
}

// opTeamRequests lists the access requests waiting for this admin (the
// requester's name and reason cleaned for display). It asks the server
// (no prompt):
//   - the pending grants of the scopes this admin administers
//     (client.PendingGrants, verified): a request with one shows its
//     approvals, and one this admin's inbox lacks is listed from it;
//   - for each other inbox request, its grant on the item's current
//     version (GetGrant of items.GrantIDFor): a complete grant (revoked or
//     expired ones stay complete on the server) means another admin
//     answered it, so it leaves the inbox instead of staying approvable.
//     The server's Complete flag is not verified here: a lying server can
//     hide a request this way, as it can by never delivering it
//     (availability, not disclosure).
func (s *Server) opTeamRequests(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	pend, err := ts.c.PendingGrants(ctx)
	if err != nil {
		return teamFail(err)
	}
	byReq := map[[16]byte]client.PendingGrant{}
	for _, p := range pend {
		byReq[p.RequestID] = p
	}
	names := ts.c.Names()
	var cur map[[16]byte]uint64 // the items' current versions, listed once when needed
	var answered [][]byte
	seen := map[[16]byte]bool{}
	out := []RequestInfo{}
	for _, b := range ts.c.Inbox().Requests {
		pr, err := ts.c.DecodeRequest(b)
		if err != nil {
			continue
		}
		rq := pr.Request
		info := RequestInfo{ID: hex.EncodeToString(rq.RequestID[:]), Item: hex.EncodeToString(rq.ItemID[:]),
			Name: hw.CleanText(names[rq.ItemID]), Requester: hw.CleanText(pr.Name), Fingerprint: pr.Fingerprint,
			Want: rq.Want.String(), Reason: hw.CleanText(pr.Reason), Group: groupLabel(st, rq.Group)}
		if p, ok := byReq[rq.RequestID]; ok {
			pendingInfo(ts, &info, p)
		} else {
			if cur == nil {
				l, err := ts.c.ListItems(ctx)
				if err != nil {
					return teamFail(err)
				}
				cur = map[[16]byte]uint64{}
				for _, it := range l {
					cur[it.ItemID] = it.V
				}
			}
			done, err := requestAnswered(ctx, ts, rq, cur)
			if err != nil {
				return teamFail(err)
			}
			if done {
				answered = append(answered, b)
				continue
			}
		}
		seen[rq.RequestID] = true
		out = append(out, info)
	}
	for _, p := range pend {
		if seen[p.RequestID] {
			continue
		}
		seen[p.RequestID] = true
		info := RequestInfo{ID: hex.EncodeToString(p.RequestID[:]), Item: hex.EncodeToString(p.ItemID[:]), Name: hw.CleanText(names[p.ItemID]),
			Requester: hw.CleanText(ts.c.MemberName(p.Grantee)), Want: (time.Duration(p.NotAfter-p.NotBefore) * time.Second).String(),
			Group: groupLabel(st, p.Group)}
		if m, ok := st.Members[p.Grantee]; ok {
			info.Fingerprint = identity.Fingerprint(ts.c.TeamID(), m.Public)
		}
		pendingInfo(ts, &info, p)
		out = append(out, info)
	}
	if len(answered) > 0 {
		for _, b := range answered {
			ts.c.DropRequest(b)
		}
		err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
			if err := s.teamPersistLocked(v, ts); err != nil {
				return err
			}
			return teamSaveLocked(v, ts)
		})
		if err != nil {
			return teamFail(err)
		}
	}
	return okData(out)
}

// requestAnswered reports whether rq's grant on its item's current version
// (cur, as listed) is complete on the server. No grant, or a refusal, is
// false; a connection failure is an error.
func requestAnswered(ctx context.Context, ts *teamSession, rq items.Request, cur map[[16]byte]uint64) (bool, error) {
	v, ok := cur[rq.ItemID]
	if !ok {
		return false, nil
	}
	view, err := ts.c.GetGrant(ctx, items.GrantIDFor(ts.c.TeamID(), rq.RequestID, rq.ItemID, rq.Requester, v))
	if se := (*client.ServerError)(nil); errors.As(err, &se) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return view.Complete, nil
}

func (s *Server) findRequest(ts *teamSession, id string) ([]byte, client.PendingRequest, bool) {
	for _, b := range ts.c.Inbox().Requests {
		pr, err := ts.c.DecodeRequest(b)
		if err == nil && hex.EncodeToString(pr.Request.RequestID[:]) == id {
			return b, pr, true
		}
	}
	return nil, client.PendingRequest{}, false
}

// errNoRequest: team-approve found the request neither in the inbox nor
// as a pending grant on the server.
var errNoRequest = fmt.Errorf("%w: no such request in the inbox, and no pending grant on it (team-sync first)", ErrNotFound)

// prepareApprove prepares an approval of request id: from the inbox
// (client.PrepareApprove), or else as a join of the pending grant on it
// (client.PrepareJoin: an admin whose inbox lacks the request). rb is the
// inbox entry (nil for a join without one). Every refusal the client can
// make before a presence prompt is made here: a stuck tier, a complete
// grant, this admin's own pending approval, the scope (P2-7, P2-10).
func (s *Server) prepareApprove(ctx context.Context, ts *teamSession, id string) ([]byte, client.PendingRequest, error) {
	if rb, _, ok := s.findRequest(ts, id); ok {
		pr, err := ts.c.PrepareApprove(ctx, rb)
		return rb, pr, err
	}
	rid, err := parseItemID(id)
	if err != nil {
		return nil, client.PendingRequest{}, badRequest("request: a request id (32 hex digits)")
	}
	pr, err := ts.c.PrepareJoin(ctx, rid)
	if errors.Is(err, client.ErrNotFound) {
		return nil, pr, errNoRequest
	}
	return nil, pr, err
}

// approvalsNeed is how many approvals pr's grant needs: max(the policy k
// now, the share def's K) (P2-5, P2-15).
func approvalsNeed(st *teamlog.State, pr client.PendingRequest) int {
	k := int(st.Policy(pr.Version.Scope, uint8(pr.Version.Tier)).K)
	if def, err := items.UnmarshalShareDef(pr.Share.Def); err == nil {
		k = max(k, int(def.K))
	}
	return k
}

// approverNames says who approved a pending grant, for the prompt.
func approverNames(ts *teamSession, apps []items.Approval) string {
	var l []string
	for _, a := range apps {
		l = append(l, fmt.Sprintf("%q", ts.c.MemberName(a.Approver)))
	}
	return strings.Join(l, ", ")
}

// grantTerms says a grant's uses and rights as team-approve takes them.
func grantTerms(uses uint32, rights uint8) string {
	u := fmt.Sprintf("uses=%d", uses)
	if uses == 0 {
		u = "uses=0 (unlimited)"
	}
	if rights == items.RightsEdit {
		return u + ", edit"
	}
	return u + ", use only"
}

// opTeamApprove (an admin of the item's scope): Args request, duration,
// uses (default 1: one use, fetched from the server; 0 only when asked:
// unlimited until the grant ends, kept on the device; R34), edit ("1":
// use+edit), reason, join ("1": the terms were not given; with a pending
// grant on the request its uses and rights are taken, else the defaults).
//
// With a pending grant on the request (k > 1, another admin approved
// first) this approval joins it: explicit terms that differ from it are
// refused (badRequest, naming its terms), its NotBefore is kept and the
// window ends at the earliest of the pending grant's end, now + duration
// and NotBefore + the tier's ceiling (client.BuildApproval). A request
// not in the inbox is joined through its pending grant
// (client.PrepareJoin).
//
// Every refusal that needs no presence comes before the prompt: those of
// prepareApprove, the terms, the reason the policy requires, and a
// duration over the tier's ceiling. The prompt names the item, the
// requester (grantee), the window, and for a join the admins who approved
// already (n of k). For a request for a group (P3-6, PF3-3) the prompt
// names the group, its member count now, its key's rekey and hash and the
// shared uses, ahead of the other lines; the group refusals (an approver
// in the group, too few admins outside it, no complete key yet, edit
// rights) come before the prompt. Data: {"grant": hex, "approvals": n,
// "need": k}.
func (s *Server) opTeamApprove(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	dur, err := time.ParseDuration(q.Args["duration"])
	if err != nil || dur <= 0 {
		return fail(badRequest("duration: e.g. 1h"))
	}
	// The terms: given, unless join=1 leaves out those not sent.
	join := q.Args["join"] == "1"
	usesSet, editSet := !join || q.Args["uses"] != "", !join || q.Args["edit"] != ""
	uses := uint32(1) // R34: one use unless the approver asks for more
	if u := q.Args["uses"]; u != "" {
		n, err := strconv.ParseUint(u, 10, 32)
		if err != nil {
			return fail(badRequest("uses: a number (default 1; 0: unlimited until the grant ends)"))
		}
		uses = uint32(n)
	}
	rights := items.RightsUse
	if q.Args["edit"] == "1" {
		rights = items.RightsEdit
	}
	rb, pr, err := s.prepareApprove(ctx, ts, q.Args["request"])
	if errors.Is(err, errNoRequest) || errors.Is(err, ErrBadRequest) {
		return fail(err)
	}
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-approve", "", hex.EncodeToString(pr.Request.ItemID[:]), err)
	}
	st := ts.c.State()
	label := itemLabel(ts, pr.Version.ItemID, pr.Version.Scope)
	itemHex := hex.EncodeToString(pr.Version.ItemID[:])
	refuse := func(err error) Response { return s.teamRefuse(ts, closes, r, "team-approve", label, itemHex, err) }
	now := s.teamClock()()
	until := now.Add(dur)
	ceil := effectiveCeiling(st, pr.Version.Scope, pr.Version.Tier)
	n, need := 1, approvalsNeed(st, pr)
	joining := ""
	if p := pr.Pending; p != nil {
		if usesSet && uses != p.Uses || editSet && rights != p.Rights {
			return refuse(badRequest("the pending grant on this request, approved by %s, is for %s; join it with the same terms "+
				"(or give none), or ask for a new request", hw.CleanText(approverNames(ts, p.Approvals)), grantTerms(p.Uses, p.Rights)))
		}
		uses, rights = p.Uses, p.Rights
		n, need = len(p.Approvals)+1, p.Need
		end := min(until.Unix(), p.NotAfter)
		if ceil > 0 {
			end = min(end, p.NotBefore+int64(ceil))
		}
		until = time.Unix(end, 0)
		joining = fmt.Sprintf("joining the grant already approved by %s (%d of %d): ", approverNames(ts, p.Approvals), n, need)
	} else if ceil > 0 && dur > time.Duration(ceil)*time.Second {
		return refuse(badRequest("duration: %s is over the ceiling of %s for this item's tier", dur, ceilingArg(ceil)))
	}
	group := pr.Request.Group != ([16]byte{})
	if group {
		// Refused here, not after the prompt by BuildApproval (P3-7); the
		// group refusals of PrepareApprove (an approver in the group, too
		// few admins outside it, a requester outside it, no complete key)
		// came before this, from prepareApprove.
		if rights != items.RightsUse {
			return refuse(badRequest("edit: a grant to a group is use only"))
		}
		if pr.Group == nil || pr.GroupKey == nil {
			return refuse(fmt.Errorf("%w: the request is for a group, and its key was not prepared", client.ErrRefused))
		}
	}
	if st.Policy(pr.Version.Scope, uint8(pr.Version.Tier)).ReasonRequired && q.Args["reason"] == "" {
		return refuse(badRequest("reason: this item's tier requires one"))
	}
	// A group grant's uses are one count for the whole group (P3-7): the
	// uses line says so itself, so no line reads as per member.
	shared, holder := "", "the member's"
	if group {
		shared, holder = ", shared by every member of the group", "each member's"
	}
	usesText := fmt.Sprintf("%d uses%s, each fetched from the server; a revoke takes effect at once", uses, shared)
	if uses == 1 {
		usesText = "one use" + shared + ", fetched from the server; a revoke takes effect at once"
	}
	if uses == 0 {
		usesText = "unlimited uses until the grant ends" + shared + "; a revoke takes effect at " + holder + " next sync"
	}
	// The window as the approval will hold it, with no clock reading in it
	// (team-preview shows the same text a moment before the real run): a
	// joined grant ends at the earliest of now + dur and the pending
	// grant's end (and its ceiling).
	window := fmt.Sprintf("for %s", dur)
	if p := pr.Pending; p != nil {
		end := p.NotAfter
		if ceil > 0 {
			end = min(end, p.NotBefore+int64(ceil))
		}
		window = fmt.Sprintf("for %s, ending no later than %s", dur, time.Unix(end, 0).UTC().Format(time.RFC3339))
	}
	// A request joined through its pending grant (not in this admin's
	// inbox) has its reason withheld, as team-requests withholds it: it is
	// not shown before the prompt.
	theirReason := fmt.Sprintf("%q", pr.Reason)
	if rb == nil {
		theirReason = "not shown (the request is not in your inbox; team requests does not show it either)"
	}
	reason := fmt.Sprintf("approve: %sgive %q, who claims to be that member (fingerprint %s), %s access %s, %s; their reason: %s",
		joining, pr.Name, pr.Fingerprint, map[uint8]string{items.RightsUse: "use", items.RightsEdit: "use+edit"}[rights], window, usesText,
		theirReason)
	details := []string{"grantee's fingerprint: " + pr.Fingerprint}
	if group {
		// PF3-3: the group's checked values first, each on its own line,
		// from the verified state and the verified key PrepareApprove
		// fetched (no clock reading: the preview's digest holds).
		reason = fmt.Sprintf("approve: %sgive group %q (scope %q, %d members now), requested by %q (fingerprint %s), use access %s, %s; their reason: %s",
			joining, pr.Group.Name, pr.Group.Scope, len(pr.Group.Members), pr.Name, pr.Fingerprint, window, usesText, theirReason)
		h := pr.GroupKey.Hash()
		// M-5: the grant follows the group, so members added later
		// get it too (P3-5: adding does not re-key).
		details = []string{
			"group id: " + hex.EncodeToString(pr.Group.ID[:]), fmt.Sprintf("group members now: %d", len(pr.Group.Members)),
			"members added later: get it too",
			fmt.Sprintf("group key: rekey %d, hash %x", pr.GroupKey.Rekey, h[:]), "requester's fingerprint: " + pr.Fingerprint,
		}
	}
	details = append(details,
		"item id: "+itemHex, fmt.Sprintf("version: %d", pr.Version.V), "tier: "+tierName(pr.Version.Tier),
		"rights: "+map[uint8]string{items.RightsUse: "use", items.RightsEdit: "use+edit"}[rights], "uses: "+usesText,
		"duration: "+window, fmt.Sprintf("approval: %d of %d", n, need),
		fmt.Sprintf("scope: %q", pr.Version.Scope), itemNameLine(ts, pr.Version.ItemID))
	if group {
		details = append(details, fmt.Sprintf("group name: %q", pr.Group.Name), fmt.Sprintf("requester's name: %q", pr.Name))
	} else {
		details = append(details, fmt.Sprintf("grantee's name: %q", pr.Name))
	}
	if joining != "" {
		details = append(details, "joining: the grant already approved by "+approverNames(ts, pr.Pending.Approvals))
	}
	details = append(details, "their reason: "+theirReason, fmt.Sprintf("your reason: %q", q.Args["reason"]))
	if err := s.teamConfirm(ctx, v, r, label, reason, details...); err != nil {
		return refuse(err)
	}
	app, ba, err := ts.c.BuildApproval(pr, dur, uses, rights, q.Args["reason"])
	if err != nil {
		return refuse(err)
	}
	// B3: the approval is on record before the server sees it.
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		e := event(audit.KindTeamApprove, &r)
		e.Item, e.ItemID, e.Decision = label, itemHex, "allow"
		e.Method = fmt.Sprintf("team-approve grant %x to %s (%s) until %s, %s; approval %d of %d",
			app.GrantID[:8], pr.Name, pr.Fingerprint, time.Unix(app.NotAfter, 0).UTC().Format(time.RFC3339), usesText, n, need)
		if group {
			e.Method += fmt.Sprintf("; for group %s (%x, %d members, key rekey %d)", hw.CleanText(pr.Group.Scope+"/"+pr.Group.Name),
				pr.Group.ID[:], len(pr.Group.Members), pr.GroupKey.Rekey)
		}
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	if err := ts.c.PostApproval(ctx, ba); err != nil {
		return refuse(fmt.Errorf("grant %x not delivered: %w", app.GrantID[:8], err))
	}
	// A pending approval keeps the request in the inbox (team-requests
	// shows it as this admin's, waiting for another); a complete grant
	// answers it.
	if rb != nil && n >= need {
		ts.c.DropRequest(rb)
	}
	err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
		if err := s.teamPersistLocked(v, ts); err != nil {
			return err
		}
		return teamSaveLocked(v, ts)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(map[string]any{"grant": hex.EncodeToString(app.GrantID[:]), "approvals": n, "need": need})
}

// DenyInfo is team-deny's Data: Server is "told" when the server
// recorded the denial (P6-11), "not told" when it could not be reached or
// refused it: the denial is then local only.
type DenyInfo struct {
	Server string `json:"server"`
}

// opTeamDeny: Arg request. The request leaves the inbox; the requester is
// not told (no grant ever arrives). Then the server is told (client.Deny),
// which records the denial and counts it for the after-denial rule; if it
// cannot be, the local deny stands and Data says so (DenyInfo).
func (s *Server) opTeamDeny(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	rb, pr, ok := s.findRequest(ts, q.Args["request"])
	if !ok {
		return fail(fmt.Errorf("%w: no such request", ErrNotFound))
	}
	ts.c.DropRequest(rb)
	err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
		if err := s.teamPersistLocked(v, ts); err != nil {
			return err
		}
		e := event(audit.KindTeamDeny, &r)
		e.Item, e.ItemID, e.Decision = itemLabel(ts, pr.Request.ItemID, ""), hex.EncodeToString(pr.Request.ItemID[:]), "deny"
		e.Method = fmt.Sprintf("team-deny request %x by %s (%s)", pr.Request.RequestID[:8], pr.Name, pr.Fingerprint)
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	// The deny is committed and audited: a failure to tell the server,
	// ErrLocked included (the session locked meanwhile), is reported in
	// Data, not as a failure of the deny.
	info := DenyInfo{Server: "told"}
	if err := ts.c.Deny(ctx, pr); err != nil {
		info.Server = "not told"
	}
	return okData(info)
}

// opTeamRevoke: Arg grant (an admin of its scope, or its grantee while it
// still holds it: for a group grant, while still in the group, M-4).
func (s *Server) opTeamRevoke(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	gid, err := parseItemID(q.Args["grant"])
	if err != nil {
		return fail(badRequest("grant: a grant id (32 hex digits)"))
	}
	label := fmt.Sprintf("team grant %x", gid[:8])
	if g, ok := ts.c.Cache().Get(gid); ok {
		label += " on " + itemLabel(ts, g.ItemID, g.Scope)
	}
	if err := s.teamConfirm(ctx, v, r, label, "revoke "+label); err != nil {
		return s.teamRefuse(ts, closes, r, "team-revoke", label, "", err)
	}
	if err := ts.c.Revoke(ctx, gid); err != nil {
		return s.teamRefuse(ts, closes, r, "team-revoke", label, "", err)
	}
	err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
		if err := s.teamPersistLocked(v, ts); err != nil {
			return err
		}
		e := event(audit.KindTeamRevoke, &r)
		e.Item, e.Decision, e.Method = label, "allow", "team-revoke"
		return s.appendKeyed(e)
	})
	return teamFail(err)
}

// GrantInfo describes a held grant.
type GrantInfo struct {
	ID       string    `json:"id"`
	Item     string    `json:"item"`
	Name     string    `json:"name,omitempty"`
	Scope    string    `json:"scope"`
	V        uint64    `json:"v"`
	Uses     uint32    `json:"uses"`
	Edit     bool      `json:"edit,omitempty"`
	NotAfter time.Time `json:"not_after"`
	Cached   bool      `json:"cached,omitempty"`
	// Reason is the approval's reason, opened with this member's envelope
	// (R40a) and cleaned for display.
	Reason string `json:"reason,omitempty"`
	// Approvers names the admins whose approvals make the grant.
	Approvers []string `json:"approvers,omitempty"`
	// Group is the grantee group of a group grant, "scope/name" ("" for a
	// personal grant).
	Group string `json:"group,omitempty"`
}

// grantApprovers names the approvers of a held grant (its approvals were
// verified when it was accepted).
func grantApprovers(ts *teamSession, g client.Grant) []string {
	var out []string
	for _, b := range g.Approvals {
		sa, err := wire.UnmarshalSigned(b)
		if err != nil {
			continue
		}
		if app, err := items.UnmarshalApproval(sa.Body); err == nil {
			out = append(out, hw.CleanText(ts.c.MemberName(app.Approver)))
		}
	}
	return out
}

func (s *Server) opTeamGrants(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	names, st := ts.c.Names(), ts.c.State()
	out := []GrantInfo{}
	for _, g := range ts.c.Cache().List() {
		out = append(out, GrantInfo{ID: hex.EncodeToString(g.GrantID[:]), Item: hex.EncodeToString(g.ItemID[:]), Name: hw.CleanText(names[g.ItemID]),
			Scope: hw.CleanText(g.Scope), V: g.V, Uses: g.Uses, Edit: g.Rights == items.RightsEdit, NotAfter: time.Unix(g.NotAfter, 0).UTC(),
			Cached: ts.c.Cache().Cached(g.GrantID), Reason: hw.CleanText(ts.c.GrantReason(g)), Approvers: grantApprovers(ts, g),
			Group: groupLabel(st, g.Group)})
	}
	return okData(out)
}

// printableName reports whether s is a non-empty name hw.CleanText shows
// unchanged (no control, format, bidi or invisible runes; at most 256).
func printableName(s string) bool { return s != "" && hw.CleanText(s) == s }

// opTeamPut: Args scope (new item), name (new item; an edit keeps the
// stored one), tier (standard, sensitive), item
// (an existing item: the next version), base (its expected current
// version); Secret: the content. One presence prompt.
func (s *Server) opTeamPut(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	var tier items.Tier
	switch q.Args["tier"] {
	case "", "standard":
		tier = items.TierStandard
		if q.Args["item"] != "" && q.Args["tier"] == "" {
			tier = 0 // keep
		}
	case "sensitive":
		tier = items.TierSensitive
	default:
		return fail(badRequest("tier: standard or sensitive"))
	}
	var item *[16]byte
	scope := q.Args["scope"]
	if a := q.Args["item"]; a != "" {
		id, err := parseItemID(a)
		if err != nil {
			return fail(err)
		}
		item = &id
	}
	var base uint64
	if b := q.Args["base"]; b != "" {
		if base, err = strconv.ParseUint(b, 10, 64); err != nil {
			return fail(badRequest("base: a version number"))
		}
	}
	name := q.Args["name"]
	if item != nil {
		// An edit keeps the item's exact stored name (and the client its
		// scope): never a display form sent back, which would rename it.
		stored := ts.c.Names()[*item]
		switch {
		case stored != "" && name != "" && name != stored:
			return fail(badRequest("name: an edit keeps the item's name (renaming is not supported); omit name"))
		case stored != "":
			name = stored
		case name == "":
			return fail(badRequest("name: the item's name is not known on this device; open it once (team-get) or give its name"))
		case !printableName(name):
			return fail(badRequest("name: control, format, bidi or invisible characters, or more than 256, are not allowed"))
		}
	} else if !printableName(name) || !printableName(scope) {
		// A new item gets a name and scope every member sees as stored
		// (hw.CleanText leaves them unchanged): nothing unprintable or
		// spoofable.
		return fail(badRequest("name and scope: required, without control, format, bidi or invisible characters, at most 256 characters"))
	}
	if q.box == nil {
		return fail(badRequest("the content travels in the request secret"))
	}
	// Content a reader could not open would cost its grant use for
	// nothing: refused before the prompt (items.DecodeContent).
	err = q.withSecret(func() error {
		_, err := items.DecodeContent(q.Secret)
		return err
	})
	if err != nil {
		return fail(badRequest("content: %v", err))
	}
	label := fmt.Sprintf("%s [team item, scope %s]", name, scope)
	what := "write a new team item"
	if item != nil {
		// An edit's prompt names the item's real scope: that of its
		// current version, fetched and verified (signed by an author
		// allowed to write it) before the prompt, never the server's
		// unverified item list or the caller's argument. The write is
		// then refused if the stored scope is another (client.PutVersion),
		// so what is consented to is what is written.
		cur, err := ts.c.Version(ctx, *item)
		if err != nil {
			return s.teamRefuse(ts, closes, r, "team-put", itemLabel(ts, *item, "(not verified)"), hex.EncodeToString(item[:]), err)
		}
		scope = cur.Scope
		label = itemLabel(ts, *item, hw.CleanText(scope))
		what = "write a new version of a team item"
	}
	if err := s.teamConfirm(ctx, v, r, label, what); err != nil {
		return s.teamRefuse(ts, closes, r, "team-put", label, "", err)
	}
	content := func(use func([]byte) error) error {
		return q.withSecret(func() error { return use(q.Secret) })
	}
	id, ver, err := ts.c.PutVersion(ctx, scope, name, tier, content, item, base)
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-put", label, "", err)
	}
	err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
		if err := s.teamPersistLocked(v, ts); err != nil {
			return err
		}
		e := event(audit.KindTeamVersion, &r)
		e.Item, e.ItemID, e.Decision = itemLabel(ts, id, hw.CleanText(scope)), hex.EncodeToString(id[:]), "allow"
		e.Method = fmt.Sprintf("team-put version %d", ver)
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(map[string]string{"item": hex.EncodeToString(id[:]), "v": strconv.FormatUint(ver, 10)})
}

// opTeamGet (team-get, team-copy): Arg item. The usual per-use prompt,
// then the item opens through a held grant (W fetched when not cached);
// the use is audited here and sent to the server (PostAudit, signed).
// Nothing is released if the local audit entry cannot be written.
func (s *Server) opTeamGet(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	item, err := parseItemID(q.Args["item"])
	if err != nil {
		return fail(err)
	}
	expired := ts.c.ExpireGrants()
	scope := ""
	held := false
	for _, g := range ts.c.Cache().List() {
		if g.ItemID == item {
			scope, held = g.Scope, true
		}
	}
	label := itemLabel(ts, item, scope)
	if !held {
		err := client.ErrNoGrant
		if len(expired) > 0 {
			err = fmt.Errorf("%w: the grant expired", client.ErrExpired)
		}
		_ = s.teamCommit(ts, closes, func(v *vault.Vault) error {
			if err := s.teamPersistLocked(v, ts); err != nil {
				return err
			}
			return teamSaveLocked(v, ts)
		})
		return s.teamRefuse(ts, closes, r, q.Op, label, hex.EncodeToString(item[:]), err)
	}
	action := "use"
	if q.Op == "team-copy" {
		action = "copy"
	}
	if err := s.teamConfirm(ctx, v, r, label, action+" team item"); err != nil {
		return s.teamRefuse(ts, closes, r, q.Op, label, hex.EncodeToString(item[:]), err)
	}
	if s.teamCallHook != nil {
		s.teamCallHook(q.Op)
	}
	// Best effort: list the items first, so a grant for a version that is
	// no longer current is refused even on the cached path, which never
	// asks the server (R41 covers only W fetched from the server). If the
	// list fails, Use still applies the last listed versions.
	_, _ = ts.c.ListItems(ctx)
	o, err := ts.c.Use(ctx, item)
	if err != nil {
		if !errors.Is(err, client.ErrLocked) {
			_ = s.teamCommit(ts, closes, func(v *vault.Vault) error {
				if perr := s.teamPersistLocked(v, ts); perr != nil {
					return perr
				}
				return teamSaveLocked(v, ts)
			})
		}
		return s.teamRefuse(ts, closes, r, q.Op, label, hex.EncodeToString(item[:]), err)
	}
	secret := o.Secret
	ps := s.wipe.park(secret)
	err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
		if err := s.teamPersistLocked(v, ts); err != nil {
			return err
		}
		e := event(audit.KindTeamUse, &r)
		e.Item, e.ItemID, e.Decision, e.Action = itemLabel(ts, item, o.Scope), hex.EncodeToString(item[:]), "allow", action
		e.Method = fmt.Sprintf("%s grant %x version %d", q.Op, o.GrantID[:8], o.V)
		if o.Group != ([16]byte{}) { // M-8: as team-request and team-approve name it
			e.Method += fmt.Sprintf(" for group %s (%x)", groupLabel(ts.c.State(), o.Group), o.Group[:])
		}
		if o.Fetched {
			e.Method += " (W fetched)"
		}
		return s.appendKeyed(e)
	})
	if !s.wipe.unpark(ps) || err != nil {
		secmem.Wipe(secret)
		if err == nil {
			err = ErrLocked
		}
		return teamFail(err)
	}
	// The server's copy of the record (spec §11.1); best effort, without
	// s.mu (the content is already released to the requester).
	go func() {
		defer func() {
			s.lockMu()
			h := s.teamUseHook
			s.mu.Unlock()
			if h != nil {
				h()
			}
		}()
		pctx, cancel := context.WithTimeout(context.Background(), client.RequestTimeout)
		defer cancel()
		if ts.c.PostAudit(pctx, client.AuditEvent{Kind: audit.KindTeamUse, ItemID: item, GrantID: o.GrantID, V: o.V,
			Time: ts.c.Now().Unix(), Detail: action}) != nil {
			return
		}
		// Its receipt is persisted now (P6-6), not at the next sync: a
		// lock before it would lose the check of the record.
		_ = s.teamCommit(ts, closes, func(v *vault.Vault) error {
			if err := s.teamPersistLocked(v, ts); err != nil {
				return err
			}
			return teamSaveLocked(v, ts)
		})
	}()
	return Response{OK: true, Data: mustJSON(map[string]string{"name": o.Name, "v": strconv.FormatUint(o.V, 10)}), Secret: secret}
}

// TeamItemInfo describes a team item in the member's scopes.
type TeamItemInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Scope  string `json:"scope"`
	V      uint64 `json:"v"`
	Tier   string `json:"tier"`
	Author string `json:"author"`
	// The effective approval policy of the item's scope and tier (§6.5):
	// approvals needed, the grant ceiling in seconds (0: until revoked)
	// and whether an approval must give a reason.
	K              int   `json:"k"`
	CeilingS       int64 `json:"ceiling_s"`
	ReasonRequired bool  `json:"reason_required,omitempty"`
	// BornK is the K of the version's epoch 0, the policy k when it was
	// written, as the server reports it (not verified): 1 means every
	// admin of that time held a_v, and raising k since has not taken it
	// away (known limitations §57: edit the item). 0, or absent (an older
	// agent or server), is unknown, never safe.
	BornK int `json:"born_k,omitempty"`
	// Decoy marks a decoy (P6-13): the server lists one only to the
	// admins of its scope. team list leaves it out; edits by name find it.
	Decoy bool `json:"decoy,omitempty"`
}

// KOneEra reports whether it is a version written while its tier's k was
// 1 in a tier whose k is now above 1 (or not known), and whether that is
// known: BornK 0 is unknown.
func (it TeamItemInfo) KOneEra() (era, known bool) {
	if it.K == 1 {
		return false, true // the tier is at k 1: nothing to mark
	}
	return it.BornK == 1, it.BornK != 0
}

// tierName is a tier as team-list reports it: its real name, or
// "unknown-N" (the CLI then applies the strictest ceiling).
func tierName(t items.Tier) string {
	switch t {
	case items.TierStandard:
		return "standard"
	case items.TierSensitive:
		return "sensitive"
	case items.TierTop:
		return "top"
	}
	return fmt.Sprintf("unknown-%d", t)
}

func (s *Server) opTeamList(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	l, err := ts.c.ListItems(ctx)
	if err != nil {
		return teamFail(err)
	}
	names := ts.c.Names()
	st := ts.c.State()
	out := []TeamItemInfo{}
	for _, it := range l {
		info := TeamItemInfo{ID: hex.EncodeToString(it.ItemID[:]), Name: hw.CleanText(names[it.ItemID]), Scope: hw.CleanText(it.Scope), V: it.V,
			Tier: tierName(items.Tier(it.Tier)), Author: hw.CleanText(ts.c.MemberName(it.Author)), BornK: int(it.BornK), Decoy: it.Decoy}
		if st != nil {
			p := st.Policy(it.Scope, it.Tier)
			info.K, info.CeilingS, info.ReasonRequired = int(p.K), int64(effectiveCeiling(st, it.Scope, items.Tier(it.Tier))), p.ReasonRequired
		}
		out = append(out, info)
	}
	return okData(out)
}

// TeamStatus is the Data of team-status.
type TeamStatus struct {
	Team        string    `json:"team"`
	TeamID      string    `json:"team_id"`
	Server      string    `json:"server"`
	Me          string    `json:"me,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	TeamAdmin   bool      `json:"team_admin,omitempty"`
	Scopes      []string  `json:"scopes,omitempty"`
	AdminOf     []string  `json:"admin_of,omitempty"`
	Members     int       `json:"members"`
	LogSize     uint64    `json:"log_size"`
	HeadTime    time.Time `json:"head_time,omitempty"`
	LastSync    time.Time `json:"last_sync,omitempty"`
	SyncError   string    `json:"sync_error,omitempty"`
	Requests    int       `json:"requests"`
	Joins       int       `json:"joins"`
	Grants      int       `json:"grants"`
	Alarms      []string  `json:"alarms,omitempty"` // verified witness alarms (N15)
	// Clock is "clock off by N s (...)" when the newest head the server
	// served shows this computer's clock off (Review Focus 1).
	Clock string `json:"clock,omitempty"`
	// Waiting is how many entries the server holds beyond the newest
	// published head at the last sync: not yet co-signed by the
	// witnesses (client.SyncResult.Waiting; the server's claim).
	Waiting uint64 `json:"waiting,omitempty"`
	// Stuck lists every stuck tier on the verified state (P2-7, P2-19):
	// fewer than k+1 admins, so no new grants.
	Stuck []string `json:"stuck,omitempty"`
	// Rerequest lists the held grants dropped since the unlock because a
	// stricter policy needs more approvals (k raised, P2-15), or an
	// approver joined the grantee group (P3-6): request access again.
	Rerequest []string `json:"rerequest,omitempty"`
	// ItemsChecked is true when KOneEra and KOneEraUnknown come from an
	// item list fetched since the unlock (team list, requests or get). False
	// or absent (an older agent): not checked, which is never "none".
	ItemsChecked bool `json:"items_checked,omitempty"`
	// KOneEra lists the versions written while their tier's k was 1, in
	// a tier whose k is above 1 now (TeamItemInfo.KOneEra), and
	// KOneEraUnknown counts those whose k when written is unknown.
	KOneEra        []string `json:"k1_era,omitempty"`
	KOneEraUnknown int      `json:"k1_era_unknown,omitempty"`
	// ReceiptsPending is how many records of this member's actions the
	// co-signed chain has not confirmed yet, and ReceiptsMissing how many
	// were reported missing since the unlock (P6-6).
	ReceiptsPending int `json:"receipts_pending"`
	ReceiptsMissing int `json:"receipts_missing"`
}

// opTeamStatus answers from memory (no network I/O).
func (s *Server) opTeamStatus(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	c := ts.c
	me := c.Keys().KeyID()
	out := TeamStatus{TeamID: hex.EncodeToString(func() []byte { t := c.TeamID(); return t[:] }()), Server: c.Addr(),
		Fingerprint: identity.Fingerprint(c.TeamID(), c.Keys().Public()), Grants: len(c.Cache().List())}
	if st := c.State(); st != nil {
		out.Team, out.Members, out.TeamAdmin = st.Name, len(st.Members), st.TeamAdmins[me]
		if m, ok := st.Members[me]; ok {
			out.Me, out.Scopes = m.Name, m.Scopes
		}
		for sc, admins := range st.Scopes {
			if admins[me] {
				out.AdminOf = append(out.AdminOf, sc)
			}
		}
		slices.Sort(out.AdminOf)
		out.Stuck = stuckLines(st.Stuck())
	}
	if h, at := c.Head(); h != nil {
		out.LogSize, out.HeadTime, out.LastSync = h.Head.Size, time.Unix(h.Head.Time, 0).UTC(), at
	}
	out.Waiting = c.Waiting()
	if off, ok := c.ClockOffset(); ok {
		dir := "ahead of"
		if off < 0 {
			dir, off = "behind", -off
		}
		out.Clock = fmt.Sprintf("clock off by %d s (at least: this computer's clock is %s the team server's, from the newest head's time)",
			int64(off/time.Second), dir)
	}
	if l, ok := c.ListedItems(); ok {
		out.ItemsChecked = true
		out.KOneEra, out.KOneEraUnknown = kOneEra(c.State(), c.Names(), l)
	}
	in := c.Inbox()
	out.Requests, out.Joins = len(in.Requests), len(in.Joins)
	s.lockMu()
	out.SyncError = hw.CleanText(ts.lastErr) // B6
	out.Rerequest = slices.Clone(ts.rerequest)
	out.ReceiptsMissing = ts.receiptsMissing
	s.mu.Unlock()
	out.ReceiptsPending = len(c.Receipts())
	for _, b := range in.Alarms {
		a, err := c.VerifyAlarm(b)
		if err != nil {
			continue
		}
		line := fmt.Sprintf("witness %x at %s: %s", a.Witness[:8], time.Unix(a.Time, 0).UTC().Format(time.RFC3339), a.Reason)
		if a.Conflict {
			line += " [CONFLICTS with the verified log]"
		}
		if len(a.Evidence) > 0 {
			line += "; " + strings.Join(a.Evidence, "; ")
		}
		out.Alarms = append(out.Alarms, hw.CleanText(line))
	}
	return okData(out)
}

// kOneEra lists the items of l whose current version was written at k 1
// in a tier whose k is not 1 now ("SCOPE/NAME vN (tier T)", sorted), and
// counts those whose k when written is unknown. Without a verified state
// the tier's k is unknown, and every version not known to be born at
// k >= 2 is reported.
func kOneEra(st *teamlog.State, names map[[16]byte]string, l map[[16]byte]proto.ItemInfo) (era []string, unknown int) {
	for id, it := range l {
		info := TeamItemInfo{BornK: int(it.BornK)}
		if st != nil {
			info.K = int(st.Policy(it.Scope, it.Tier).K)
		}
		is, known := info.KOneEra()
		switch {
		case !known:
			unknown++
		case is:
			name := names[id]
			if name == "" {
				name = "(item " + hex.EncodeToString(id[:8]) + ")"
			}
			era = append(era, hw.CleanText(fmt.Sprintf("%s/%s v%d (tier %s)", it.Scope, name, it.V, tierName(items.Tier(it.Tier)))))
		}
	}
	slices.Sort(era)
	return era, unknown
}

// AlertInfo is one server alert (team-alerts), verified: its time (UTC),
// rule name, scope, subject (name, fingerprint and key id), item (id, and
// name where this vault knows it), grant, group, source, counts and note.
// Chain is the index of the alert's record in the server's chain (nil:
// the server could not record it).
type AlertInfo struct {
	Time        time.Time `json:"time"`
	Rule        string    `json:"rule"`
	Scope       string    `json:"scope,omitempty"`
	Subject     string    `json:"subject,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	SubjectID   string    `json:"subject_id,omitempty"`
	Item        string    `json:"item,omitempty"`
	ItemName    string    `json:"item_name,omitempty"`
	Grant       string    `json:"grant,omitempty"`
	Group       string    `json:"group,omitempty"`
	Source      string    `json:"source,omitempty"`
	Count       uint32    `json:"count"`
	Suppressed  uint32    `json:"suppressed"`
	Dropped     uint32    `json:"dropped"`
	Note        string    `json:"note,omitempty"`
	Chain       *uint64   `json:"chain,omitempty"`
}

// alertInfo is a's AlertInfo, its texts cleaned for a terminal.
func alertInfo(a client.Alert) AlertInfo {
	hexOr := func(b []byte) string {
		for _, x := range b {
			if x != 0 {
				return hex.EncodeToString(b)
			}
		}
		return ""
	}
	out := AlertInfo{Time: time.Unix(a.Time, 0).UTC(), Rule: proto.RuleName(a.Rule), Scope: hw.CleanText(a.Scope),
		Subject: hw.CleanText(a.SubjectName), Fingerprint: a.SubjectFingerprint, SubjectID: hexOr(a.Subject[:]),
		Item: hexOr(a.Item[:]), ItemName: hw.CleanText(a.ItemName), Grant: hexOr(a.Grant[:]), Group: hexOr(a.Group[:]),
		Source: hw.CleanText(a.Source), Count: a.Count, Suppressed: a.Suppressed, Dropped: a.Dropped, Note: hw.CleanText(a.Note)}
	if a.Chain != proto.NoChain {
		out.Chain = &a.Chain
	}
	return out
}

// alertEvent is the audit event of a verified alert at receipt
// (KindTeamAlert): rule, scope, subject fingerprint, item id, counts.
func alertEvent(r *policy.Requester, a client.Alert) audit.Event {
	e := event(audit.KindTeamAlert, r)
	subject, item := "none", "none"
	if a.Subject != ([32]byte{}) {
		subject = a.SubjectFingerprint
		if subject == "" {
			subject = fmt.Sprintf("key %x", a.Subject[:8])
		}
	}
	if a.Item != ([16]byte{}) {
		item = hex.EncodeToString(a.Item[:])
		e.ItemID = item
	}
	e.Decision = "alert"
	e.Method = hw.CleanText(fmt.Sprintf("rule %s, scope %q, subject %s, item %s, count %d, suppressed %d, dropped %d; %s",
		proto.RuleName(a.Rule), a.Scope, subject, item, a.Count, a.Suppressed, a.Dropped, a.Note))
	return e
}

// opTeamAlerts lists the server alerts in the inbox, newest first (Data
// {"alerts": [...]}), each verified again on the verified state (none
// before the first sync since the unlock: ErrNoHead). With Arg clear it
// then drops the alerts it read from the inbox (one that no longer
// verifies too), and persists it; one received meanwhile stays.
func (s *Server) opTeamAlerts(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	if ts.c.State() == nil {
		return teamFail(client.ErrNoHead)
	}
	in := ts.c.Inbox().Alerts
	out := []AlertInfo{}
	for i := len(in) - 1; i >= 0; i-- {
		a, err := ts.c.VerifyAlert(in[i])
		if err != nil {
			continue // verified at receipt; a later state may not hold its node
		}
		out = append(out, alertInfo(a))
	}
	slices.SortStableFunc(out, func(a, b AlertInfo) int { return b.Time.Compare(a.Time) })
	if q.Args["clear"] != "" && len(in) > 0 {
		for _, b := range in {
			ts.c.DropAlert(b)
		}
		err := s.teamCommit(ts, closes, func(v *vault.Vault) error {
			if err := s.teamPersistLocked(v, ts); err != nil {
				return err
			}
			return teamSaveLocked(v, ts)
		})
		if err != nil {
			return teamFail(err)
		}
	}
	return okData(map[string]any{"alerts": out})
}

// opTeamSync syncs now.
func (s *Server) opTeamSync(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	res, err := s.teamSyncNow(ctx, ts, &r)
	if err != nil {
		return teamFail(err)
	}
	out := map[string]any{"log_size": res.Head.Size, "granted": len(res.Granted), "removed": len(res.Removed),
		"requests": res.Requests, "joins": res.Joins, "alarms": len(res.Alarms), "alerts": len(res.Alerts)}
	if res.Waiting > 0 {
		out["waiting"] = res.Waiting
	}
	if len(res.Stuck) > 0 {
		out["stuck"] = stuckLines(res.Stuck)
	}
	if len(res.Rerequest) > 0 {
		// The lines this sync added (teamSyncNow), naming each grant.
		s.lockMu()
		out["rerequest"] = slices.Clone(ts.rerequest[max(0, len(ts.rerequest)-len(res.Rerequest)):])
		s.mu.Unlock()
	}
	return okData(out)
}

func mustJSON(v any) []byte {
	r := okData(v)
	return r.Data
}

// handleTeam dispatches the team ops; Arg "shown" (a PromptPreview
// digest) goes to teamConfirm.
func (s *Server) handleTeam(ctx context.Context, r policy.Requester, q *Request) (Response, bool) {
	if q.Op == "team-preview" {
		return s.opTeamPreview(ctx, r, q), true
	}
	op, ok := s.teamOps()[q.Op]
	if !ok {
		return Response{}, false
	}
	if d := q.Args["shown"]; d != "" {
		ctx = context.WithValue(ctx, shownKey{}, d)
	}
	return op(ctx, r, q), true
}

// teamOps maps each team op to its handler.
func (s *Server) teamOps() map[string]func(context.Context, policy.Requester, *Request) Response {
	return map[string]func(context.Context, policy.Requester, *Request) Response{
		"team-found-start": s.opTeamFoundStart, "team-found-join": s.opTeamFoundJoin, "team-found-finish": s.opTeamFoundFinish,
		"team-status": s.opTeamStatus, "team-sync": s.opTeamSync, "team-invite": s.opTeamInvite, "team-invite-cancel": s.opTeamInviteCancel, "team-join": s.opTeamJoin, "team-join-wait": s.opTeamJoinWait,
		"team-admit-list": s.opTeamAdmitList, "team-admit": s.opTeamAdmit, "team-propose": s.opTeamPropose,
		"team-pending": s.opTeamPending, "team-cosign": s.opTeamCosign, "team-request": s.opTeamRequest,
		"team-approve": s.opTeamApprove, "team-deny": s.opTeamDeny, "team-revoke": s.opTeamRevoke,
		"team-grants": s.opTeamGrants, "team-put": s.opTeamPut, "team-get": s.opTeamGet, "team-copy": s.opTeamGet,
		"team-list": s.opTeamList, "team-reset": s.opTeamReset, "team-requests": s.opTeamRequests,
		"team-policy": s.opTeamPolicy, "team-groups": s.opTeamGroups, "team-alerts": s.opTeamAlerts,
		"team-alert-rules": s.opTeamAlertRules, "team-alert-rules-set": s.opTeamAlertRulesSet,
		"team-decoys": s.opTeamDecoys, "team-decoy-set": s.opTeamDecoySet,
		"team-rotate-list": s.opTeamRotateList, "team-report": s.opTeamReport, "team-report-verify": s.opTeamReportVerify,
	}
}

// parallel is envs with n elements: cut, or padded with nil (no
// envelope), so it stays parallel to a grant's n approvals.
func parallel(envs [][]byte, n int) [][]byte {
	out := make([][]byte, n)
	copy(out, envs)
	return out
}

// GroupInfo describes a live group (team-groups), on the verified state:
// its members' names (sorted), its re-key count, whether this member is
// in it, Approvers (the scope's admins outside it: a group grant needs
// NeedK of them, P3-15) and NeedK, the highest policy k of the scope's
// tiers (no share epoch is known here, so an item whose epoch's K is
// higher needs more, PF3-6). KeyReady (with Arg keys=1, for a member of
// the group or an admin of its scope; nil otherwise) says whether the
// group's latest complete key is at its current re-key count, so it takes
// new approvals.
type GroupInfo struct {
	ID        string   `json:"id"`
	Scope     string   `json:"scope"`
	Name      string   `json:"name"`
	Members   []string `json:"members,omitempty"`
	Rekey     uint32   `json:"rekey"`
	Member    bool     `json:"member,omitempty"`
	Approvers int      `json:"approvers"`
	NeedK     int      `json:"need_k"`
	KeyReady  *bool    `json:"key_ready,omitempty"`
	// KeyError says why KeyReady is not known for this group: the key
	// check failed, or (KeyCapped) it was not run because more groups
	// than maxGroupKeyChecks were listed.
	KeyError  string `json:"key_error,omitempty"`
	KeyCapped bool   `json:"key_capped,omitempty"`
}

// maxGroupKeyChecks caps the GroupKey round trips of one team-groups
// keys=1 (proto.MaxGroupJobs; a var so tests can lower it).
var maxGroupKeyChecks = proto.MaxGroupJobs

// opTeamGroups lists the live groups of every scope, or of Arg scope, on
// the verified state. No I/O, except with Arg keys=1 one GroupKey per group
// this member may read the key of (a member of the group, or an admin of
// its scope), at most maxGroupKeyChecks: not ready is a key still pending
// or a group that changed; any other failure (and a group past the cap)
// shows in that group's KeyError, and only a lock fails the listing.
func (s *Server) opTeamGroups(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	scopes := slices.Sorted(maps.Keys(st.Scopes))
	if sc := q.Args["scope"]; sc != "" {
		if _, ok := st.Scopes[sc]; !ok {
			return fail(fmt.Errorf("%w: no scope %q", ErrNotFound, hw.CleanText(sc)))
		}
		scopes = []string{sc}
	}
	keys := q.Args["keys"] == "1"
	me := ts.c.Keys().KeyID()
	checks := 0
	out := []GroupInfo{}
	for _, sc := range scopes {
		need := 0
		for _, tier := range []items.Tier{items.TierStandard, items.TierSensitive} {
			need = max(need, int(st.Policy(sc, uint8(tier)).K))
		}
		admins := st.ScopeAdmins(sc)
		for _, g := range st.ScopeGroups(sc) {
			info := GroupInfo{ID: hex.EncodeToString(g.ID[:]), Scope: hw.CleanText(g.Scope), Name: hw.CleanText(g.Name), Rekey: g.Rekey,
				Member: g.Members[me], NeedK: need}
			for _, id := range st.GroupMembers(g.ID) {
				info.Members = append(info.Members, hw.CleanText(ts.c.MemberName(id)))
			}
			slices.Sort(info.Members)
			for _, id := range admins {
				if !g.Members[id] {
					info.Approvers++
				}
			}
			if keys && (info.Member || client.IsAdminOf(st, me, sc)) {
				if checks >= maxGroupKeyChecks {
					info.KeyError, info.KeyCapped = fmt.Sprintf("more than %d groups listed; name a scope", maxGroupKeyChecks), true
				} else {
					checks++
					_, err := ts.c.GroupKey(ctx, g.ID)
					ready := err == nil
					switch {
					case errors.Is(err, client.ErrLocked), errors.Is(err, ErrLocked):
						return teamFail(err)
					case err == nil, errors.Is(err, client.ErrGroupKeyPending), errors.Is(err, client.ErrGroupChanged):
						info.KeyReady = &ready
					default:
						info.KeyError = hw.CleanText(teamDetail(err) + ": " + strings.TrimPrefix(err.Error(), "team: "))
					}
				}
			}
			out = append(out, info)
		}
	}
	return okData(out)
}

// ---- alert thresholds (P6-9, P6-14) ----

// RuleInfo is one tunable alert rule's thresholds (team-alert-rules):
// Window in seconds, Share and Part in percent (0: the rule has none);
// Default when they are the defaults.
type RuleInfo struct {
	Rule    string `json:"rule"`
	N       uint32 `json:"n"`
	Window  uint32 `json:"window,omitempty"`
	Share   uint8  `json:"share,omitempty"`
	Part    uint8  `json:"part,omitempty"`
	Default bool   `json:"default,omitempty"`
}

// PendingRulesInfo is a thresholds change waiting for a second team
// admin: its sequence, each changed field ("rule field: old → new", on
// the thresholds in force), and the signatures it has (Have of Need, by
// Signers). Unverified says why it failed the checks (then nothing else
// in it is checked).
type PendingRulesInfo struct {
	Seq        uint64   `json:"seq"`
	Changes    []string `json:"changes,omitempty"`
	Have       int      `json:"have"`
	Need       int      `json:"need"`
	Signers    []string `json:"signers,omitempty"`
	Unverified string   `json:"unverified,omitempty"`
}

// AlertRulesInfo is team-alert-rules' Data: the thresholds in force (the
// defaults at Seq 0 when no setting applied), who signed them, why they
// do not verify (Unverified: then they are only what the server
// claims), and the changes waiting.
type AlertRulesInfo struct {
	Seq        uint64             `json:"seq"`
	Rules      []RuleInfo         `json:"rules"`
	Signers    []string           `json:"signers,omitempty"`
	Unverified string             `json:"unverified,omitempty"`
	Pending    []PendingRulesInfo `json:"pending,omitempty"`
}

// alertRulesSeenField is the identity item's field holding the alert
// thresholds high-water mark (teamSession.rulesSeen).
const alertRulesSeenField = "alert-rules-seen"

// rulesView is the thresholds settings the server holds, verified: the
// applied one (nil: none, the defaults are in force) and those waiting;
// seen, the high-water mark (nil: none); rollback, why the applied one
// falls below it ("" if it does not), and rollbackKind its kind
// (rulesRollback); advance, the applied body to keep as the new
// high-water mark (nil: none).
type rulesView struct {
	applied      *client.VerifiedSetting
	pending      []client.VerifiedSetting
	seen         *proto.Setting
	rollback     string
	rollbackKind string
	advance      []byte
}

// alertRules reads the thresholds settings (rulesView). Only a team admin
// on the verified state reads them (client.ErrNotAdmin).
func (s *Server) alertRules(ctx context.Context, ts *teamSession) (*rulesView, error) {
	st := ts.c.State()
	if st == nil {
		return nil, client.ErrNoHead
	}
	if !st.TeamAdmins[ts.c.Keys().KeyID()] {
		return nil, fmt.Errorf("%w: the alert thresholds are for team admins", client.ErrNotAdmin)
	}
	l, err := ts.c.Settings(ctx, proto.SettingAlertRules, "")
	if err != nil {
		return nil, err
	}
	return s.rulesViewOf(ts, l), nil
}

// rulesViewOf builds the rulesView of l, the verified thresholds
// settings, against ts's high-water mark.
func (s *Server) rulesViewOf(ts *teamSession, l []client.VerifiedSetting) *rulesView {
	rv := &rulesView{}
	for i := range l {
		switch {
		case l[i].Pending:
			rv.pending = append(rv.pending, l[i])
		case rv.applied == nil || l[i].Setting.Seq > rv.applied.Setting.Seq:
			rv.applied = &l[i]
		}
	}
	s.lockMu()
	seenBody := bytes.Clone(ts.rulesSeen)
	s.mu.Unlock()
	if seenBody != nil {
		if set, err := proto.UnmarshalSetting(seenBody); err == nil {
			rv.seen = &set
		}
	}
	rv.rollbackKind, rv.rollback = rollbackOf(rv.seen, seenBody, rv.applied)
	if a := rv.applied; rv.rollback == "" && a != nil && !a.Unverified && (rv.seen == nil || a.Setting.Seq > rv.seen.Seq) {
		rv.advance = a.Body
	}
	return rv
}

// rulesRollback is why applied, the thresholds the server holds, fall
// below seen (seenBody signed), the newest this member verified: an
// older sequence, another body at the same one, or a rule less sensitive
// than seen's (until plan 4 they only tighten, P6-9); "" if they do not.
// Applied's claim is judged when it verified, or failed only for the
// roles at its log size (NoHistory); one failing another check is never
// built on anyway.
func rulesRollback(seen *proto.Setting, seenBody []byte, applied *client.VerifiedSetting) string {
	_, why := rollbackOf(seen, seenBody, applied)
	return why
}

// rollbackOf is rulesRollback's text with its kind: "below-floor",
// "none-held", "older-seq", "other-body", "older-log-size" or "looser"
// ("" with no rollback). The text embeds numbers the server chooses; the
// kind does not, so a sync audits once per kind (T6 M2).
func rollbackOf(seen *proto.Setting, seenBody []byte, applied *client.VerifiedSetting) (kind, why string) {
	switch {
	case applied != nil && applied.BelowFloor:
		return "below-floor", applied.Reason
	case seen == nil:
		return "", ""
	case applied == nil:
		return "none-held", fmt.Sprintf("the server holds no thresholds setting; this computer verified seq %d", seen.Seq)
	case applied.Unverified && !applied.NoHistory:
		return "", ""
	}
	a := applied.Setting
	switch {
	case a.Seq < seen.Seq:
		return "older-seq", fmt.Sprintf("the server holds seq %d; this computer verified seq %d", a.Seq, seen.Seq)
	case a.Seq == seen.Seq && !bytes.Equal(applied.Body, seenBody):
		return "other-body", fmt.Sprintf("the server holds another setting at seq %d than the one this computer verified", a.Seq)
	case a.LogSize < seen.LogSize:
		return "older-log-size", fmt.Sprintf("seq %d is signed at log size %d, before seq %d this computer verified (log size %d)", a.Seq, a.LogSize, seen.Seq, seen.LogSize)
	}
	for i, r := range a.Rules {
		if i < len(seen.Rules) && !proto.MoreSensitive(seen.Rules[i], r) {
			return "looser", fmt.Sprintf("seq %d has %s looser than seq %d this computer verified", a.Seq, proto.RuleName(r.Rule), seen.Seq)
		}
	}
	return "", ""
}

// noteRules records what alertRules found: a rollback is audited
// (team-sync, decision rollback), by an op's real run (never its
// preview) and by a sync when it differs from the last a sync audited;
// a newer verified setting becomes the high-water mark, persisted and
// saved (unless a newer one already is).
func (s *Server) noteRules(ctx context.Context, ts *teamSession, closes uint64, r *policy.Requester, rv *rulesView, sync bool) error {
	if rv.rollback == "" && sync {
		s.lockMu()
		ts.rulesAudited = "" // over: the next rollback is audited again
		s.mu.Unlock()
	}
	if rv.rollback == "" && rv.advance == nil {
		return nil
	}
	return s.teamCommit(ts, closes, func(v *vault.Vault) error {
		if rv.rollback != "" {
			if ctx.Value(previewKey{}) != nil || sync && ts.rulesAudited == rv.rollbackKind {
				return nil
			}
			if sync {
				ts.rulesAudited = rv.rollbackKind
			}
			e := event(audit.KindTeamSync, r)
			e.Item, e.Decision = "team alert thresholds", "rollback"
			e.Method = hw.CleanText("team-alert-rules: " + rv.rollback)
			return s.appendKeyed(e)
		}
		next, err := proto.UnmarshalSetting(rv.advance)
		if err != nil {
			return nil
		}
		if cur, err := proto.UnmarshalSetting(ts.rulesSeen); err == nil && cur.Seq >= next.Seq {
			return nil
		}
		ts.rulesSeen = bytes.Clone(rv.advance)
		if err := s.teamPersistLocked(v, ts); err != nil {
			return err
		}
		return teamSaveLocked(v, ts)
	})
}

// rulesBase is what a thresholds change is built on: the verified rules
// in force and their sequence (the defaults at 0 when none applied).
// When the applied ones failed only for the roles at their log size
// (NoHistory), the base is, rule by rule, the stricter of the high-water
// mark and the defaults, at the server's claimed sequence, and note says
// so (a prompt line). A rollback, or applied rules that fail another
// check, are refused: never built on.
func rulesBase(rv *rulesView) (rules []proto.RuleSetting, seq uint64, note string, err error) {
	if rv.rollback != "" {
		return nil, 0, "", fmt.Errorf("%w: the alert thresholds were rolled back (%s); not building a change on them", client.ErrRefused, rv.rollback)
	}
	a := rv.applied
	switch {
	case a == nil:
		return proto.DefaultRules(), 0, "", nil
	case !a.Unverified:
		return a.Setting.Rules, a.Setting.Seq, "", nil
	case !a.NoHistory:
		return nil, 0, "", fmt.Errorf("%w: the alert thresholds in force do not verify (%s); not building a change on them", client.ErrRefused, a.Reason)
	}
	rules = proto.DefaultRules()
	if rv.seen != nil {
		for i := range rules {
			if i < len(rv.seen.Rules) {
				rules[i] = proto.Stricter(rules[i], rv.seen.Rules[i])
			}
		}
	}
	return rules, a.Setting.Seq, "base: not verified (" + a.Reason + "); the stricter of the defaults and the last thresholds verified here", nil
}

// ruleField is field f of r (n, window, share or part).
func ruleField(r proto.RuleSetting, f string) uint32 {
	switch f {
	case "window":
		return r.Window
	case "share":
		return uint32(r.Share)
	case "part":
		return uint32(r.Part)
	}
	return r.N
}

// fieldText is a field's value with its unit: "3600 s", "80 %", "20".
func fieldText(f string, v uint32) string {
	switch f {
	case "window":
		return fmt.Sprintf("%d s", v)
	case "share", "part":
		return fmt.Sprintf("%d %%", v)
	}
	return strconv.FormatUint(uint64(v), 10)
}

// ruleLines are rule next's fields, one per line: "n: 20 → 10" where it
// changes from cur, "window: 3600 s" where it does not.
func ruleLines(cur, next proto.RuleSetting) []string {
	var out []string
	for _, f := range proto.RuleFields(next.Rule) {
		a, b := ruleField(cur, f), ruleField(next, f)
		if a == b {
			out = append(out, f+": "+fieldText(f, b))
		} else {
			out = append(out, f+": "+fieldText(f, a)+" → "+fieldText(f, b))
		}
	}
	return out
}

// ruleChanges are the changed fields of next against cur (parallel,
// CheckRules order): "late-use share: 80 % → 70 %".
func ruleChanges(cur, next []proto.RuleSetting) []string {
	var out []string
	for i, n := range next {
		if i >= len(cur) {
			break
		}
		for _, f := range proto.RuleFields(n.Rule) {
			if a, b := ruleField(cur[i], f), ruleField(n, f); a != b {
				out = append(out, proto.RuleName(n.Rule)+" "+f+": "+fieldText(f, a)+" → "+fieldText(f, b))
			}
		}
	}
	return out
}

func memberNames(ts *teamSession, ids [][32]byte) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = hw.CleanText(ts.c.MemberName(id))
	}
	return out
}

// opTeamAlertRules lists the alert thresholds in force, each rule with
// its values, and the changes waiting, each verified (a team admin's op).
// Verified thresholds newer than the high-water mark become it; ones
// below it are shown Unverified as a rollback, and audited.
func (s *Server) opTeamAlertRules(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	rv, err := s.alertRules(ctx, ts)
	if err != nil {
		return teamFail(err)
	}
	if err := s.noteRules(ctx, ts, closes, &r, rv, false); err != nil {
		return teamFail(err)
	}
	applied, pending := rv.applied, rv.pending
	rules, seq := proto.DefaultRules(), uint64(0)
	if applied != nil {
		rules, seq = applied.Setting.Rules, applied.Setting.Seq
	}
	out := AlertRulesInfo{Seq: seq}
	if applied != nil {
		out.Signers = memberNames(ts, applied.Signers)
		if applied.Unverified {
			out.Unverified = hw.CleanText(applied.Reason)
		}
	}
	if rv.rollback != "" {
		out.Unverified = hw.CleanText("rollback: " + rv.rollback)
	}
	defs := proto.DefaultRules()
	for i, x := range rules {
		out.Rules = append(out.Rules, RuleInfo{Rule: proto.RuleName(x.Rule), N: x.N, Window: x.Window, Share: x.Share, Part: x.Part,
			Default: i < len(defs) && x == defs[i]})
	}
	for _, p := range pending {
		pi := PendingRulesInfo{Seq: p.Setting.Seq, Have: len(p.Signers), Need: proto.SettingSigners, Signers: memberNames(ts, p.Signers)}
		if p.Unverified {
			pi.Unverified = hw.CleanText(p.Reason)
		} else {
			pi.Changes = ruleChanges(rules, p.Setting.Rules)
		}
		out.Pending = append(out.Pending, pi)
	}
	return okData(out)
}

// opTeamAlertRulesSet: Arg rule (a tunable rule's name) and at least one
// of n, window (seconds), share and part (percent), each a field of that
// rule. It builds the next thresholds setting from the verified one in
// force (the defaults at sequence 0 when none applied), changing only
// what the Args name, so two team admins who run the same command sign
// the same bytes. Refused before the prompt: a caller who is not a team
// admin, a field the rule lacks or out of its bounds, a change of
// nothing, a looser threshold (P6-9: until plan 4), thresholds in force
// that do not verify (they are not built on) or fall below the
// high-water mark (a rollback, audited), another change waiting at that
// sequence, and one this member signed already. Thresholds in force that
// fail only for the roles at their log size are built on as rulesBase
// says, and the prompt says so. The setting's LogSize is this member's
// verified log size, or the one of the verified change waiting at its
// sequence (so both admins sign the same bytes). The prompt's details
// are the change, the rule, each of its fields, the base when it is not
// verified, and the sequence.
// Data: applied, have, need, seq and body (the SHA-256 of the signed
// body, hex).
func (s *Server) opTeamAlertRulesSet(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	var rule uint8
	for id := proto.RuleRequestBurst; id <= proto.RuleSettingChanged; id++ {
		if proto.Tunable(id) && proto.RuleName(id) == q.Args["rule"] {
			rule = id
		}
	}
	if rule == 0 {
		return fail(badRequest("rule: request-burst, off-hours, late-use, after-denial or refused-connections"))
	}
	fields := proto.RuleFields(rule)
	given := map[string]uint32{}
	for _, f := range []string{"n", "window", "share", "part"} {
		a, ok := q.Args[f]
		if !ok || a == "" {
			continue
		}
		if !slices.Contains(fields, f) {
			return fail(badRequest("%s: %s has no %s (its fields: %s)", f, proto.RuleName(rule), f, strings.Join(fields, ", ")))
		}
		n, err := strconv.ParseUint(a, 10, 32)
		if err != nil {
			return fail(badRequest("%s: a whole number", f))
		}
		given[f] = uint32(n)
	}
	if len(given) == 0 {
		return fail(badRequest("give a field to change: %s", strings.Join(fields, ", ")))
	}
	rv, err := s.alertRules(ctx, ts)
	if err != nil {
		return teamFail(err)
	}
	if err := s.noteRules(ctx, ts, closes, &r, rv, false); err != nil {
		return teamFail(err)
	}
	cur, seq, baseNote, err := rulesBase(rv)
	if err != nil {
		return teamFail(err)
	}
	pending := rv.pending
	next := proto.Setting{TeamID: ts.c.TeamID(), Kind: proto.SettingAlertRules, Seq: seq + 1, LogSize: ts.c.State().Seq, Rules: slices.Clone(cur)}
	for _, p := range pending {
		if !p.Unverified && p.Setting.Seq == next.Seq {
			next.LogSize = p.Setting.LogSize // verified: at most this member's log size
		}
	}
	i := slices.IndexFunc(next.Rules, func(x proto.RuleSetting) bool { return x.Rule == rule })
	if i < 0 {
		return teamFail(fmt.Errorf("%w: the thresholds in force lack %s", client.ErrRefused, proto.RuleName(rule)))
	}
	for f, n := range given {
		switch f {
		case "n":
			next.Rules[i].N = n
		case "window":
			next.Rules[i].Window = n
		case "share", "part":
			if n > 255 {
				return fail(badRequest("%s: a percentage", f))
			}
			if f == "share" {
				next.Rules[i].Share = uint8(n)
			} else {
				next.Rules[i].Part = uint8(n)
			}
		}
	}
	switch {
	case next.Rules[i] == cur[i]:
		return teamFail(fmt.Errorf("%w: the setting changes nothing", client.ErrRefused))
	case !proto.MoreSensitive(cur[i], next.Rules[i]):
		return teamFail(fmt.Errorf("%w: loosening an alert threshold needs security keys (plan 4)", client.ErrRefused))
	}
	if err := proto.CheckRules(next.Rules); err != nil {
		return teamFail(fmt.Errorf("%w: %v", client.ErrRefused, err))
	}
	body := next.Marshal()
	me := ts.c.Keys().KeyID()
	for _, p := range pending {
		if p.Unverified || p.Setting.Seq != next.Seq {
			continue
		}
		if !bytes.Equal(p.Body, body) {
			return teamFail(fmt.Errorf("%w: another change is waiting: see coffer team alerts rules", client.ErrRefused))
		}
		if slices.Contains(p.Signers, me) {
			return teamFail(fmt.Errorf("%w: you signed this change already; a second team admin runs the same command", client.ErrSameAdmin))
		}
	}
	label := "team alert thresholds"
	details := append([]string{"change: alert thresholds", "rule: " + proto.RuleName(rule)}, ruleLines(cur[i], next.Rules[i])...)
	if baseNote != "" {
		details = append(details, baseNote)
	}
	details = append(details, fmt.Sprintf("seq: %d", next.Seq))
	reason := "tighten the team's alert thresholds of " + proto.RuleName(rule)
	if err := s.teamConfirm(ctx, v, r, label, reason, details...); err != nil {
		return s.teamRefuse(ts, closes, r, "team-alert-rules-set", label, "", err)
	}
	res, err := ts.c.SignSetting(ctx, next)
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-alert-rules-set", label, "", err)
	}
	sum := sha256.Sum256(body)
	err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
		if err := s.teamPersistLocked(v, ts); err != nil {
			return err
		}
		e := event(audit.KindTeamLog, &r)
		e.Item, e.Decision = label, "allow"
		e.Method = hw.CleanText(fmt.Sprintf("team-alert-rules-set seq %d: %s; signed %d of %d (applied %v)", next.Seq,
			strings.Join(ruleChanges(cur, next.Rules), "; "), res.Have, res.Need, res.Applied))
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(map[string]any{"applied": res.Applied, "have": res.Have, "need": res.Need, "seq": next.Seq, "body": hex.EncodeToString(sum[:])})
}

// ---- decoys (P6-13, P6-14) ----

// DecoyInfo is one decoy setting of a scope (team-decoys), verified: the
// item (its name where known here), the sequence, whether it marks or
// unmarks, whether it waits for a second admin, its signatures (Have of
// Need, by Signers), and why it does not verify (Unverified: then the
// rest is only what the server claims).
type DecoyInfo struct {
	Scope      string   `json:"scope"`
	Item       string   `json:"item"`
	Name       string   `json:"name,omitempty"`
	Seq        uint64   `json:"seq"`
	Decoy      bool     `json:"decoy"`
	Pending    bool     `json:"pending,omitempty"`
	Have       int      `json:"have"`
	Need       int      `json:"need"`
	Signers    []string `json:"signers,omitempty"`
	Unverified string   `json:"unverified,omitempty"`
}

// adminScopes is the scopes me administers on st (a team admin: every
// one), sorted.
func adminScopes(st *teamlog.State, me [32]byte) []string {
	var out []string
	for sc := range st.Scopes {
		if slices.Contains(st.ScopeAdmins(sc), me) {
			out = append(out, sc)
		}
	}
	slices.Sort(out)
	return out
}

// opTeamDecoys lists the verified decoy settings, applied and waiting, of
// the scopes the caller administers on its verified state (Arg scope: that
// one only, which it must administer), each with its item's name where
// known here.
func (s *Server) opTeamDecoys(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	scopes := adminScopes(st, ts.c.Keys().KeyID())
	if sc := q.Args["scope"]; sc != "" {
		if !slices.Contains(scopes, sc) {
			return teamFail(fmt.Errorf("%w: decoys are listed to the admins of their scope", client.ErrNotAdmin))
		}
		scopes = []string{sc}
	}
	names := ts.c.Names()
	out := []DecoyInfo{}
	for _, sc := range scopes {
		l, err := ts.c.Decoys(ctx, sc)
		if err != nil {
			return teamFail(err)
		}
		for _, d := range l {
			info := DecoyInfo{Scope: hw.CleanText(sc), Item: hex.EncodeToString(d.Setting.Item[:]), Name: hw.CleanText(names[d.Setting.Item]),
				Seq: d.Setting.Seq, Decoy: d.Setting.Decoy, Pending: d.Pending, Have: len(d.Signers), Need: proto.SettingSigners,
				Signers: memberNames(ts, d.Signers)}
			if d.Unverified {
				info.Unverified = hw.CleanText(d.Reason)
			}
			out = append(out, info)
		}
	}
	return okData(out)
}

// opTeamDecoySet: Args item (a team item id) and decoy (true: mark it a
// decoy; false: unmark it). The caller must be an admin of the item's
// scope on its verified state; the item's scope is the one the server
// lists it under (an admin's list holds its decoys). The setting is the
// next one of the item's verified decoy settings (sequence 1 when none
// applied): its LogSize this member's verified log size, or the one of
// the verified change waiting at that sequence, so both admins sign the
// same bytes. Refused before the prompt: a caller who is not an admin of
// the scope, a change of nothing, an applied setting that does not verify
// (not built on; one failing only for the roles at its log size is), a
// different change waiting (an unmark waiting when marking, or the
// reverse), and one this member signed already. The prompt's details are
// the change, the scope, the item and the sequence.
// Data: applied, have, need and seq.
func (s *Server) opTeamDecoySet(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, v, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	item, err := parseItemID(q.Args["item"])
	if err != nil {
		return fail(err)
	}
	var mark bool
	switch q.Args["decoy"] {
	case "true":
		mark = true
	case "false":
	default:
		return fail(badRequest("decoy: true (mark) or false (unmark)"))
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	me := ts.c.Keys().KeyID()
	if len(adminScopes(st, me)) == 0 {
		return teamFail(fmt.Errorf("%w: marking a decoy needs two admins of its scope", client.ErrNotAdmin))
	}
	// The scope is the item's current verified one (T6-5, I4): that of
	// its signed current version (Version checks the author's
	// signature), never the server's unsigned item list. An admin's
	// fetch raises no alert.
	cv, err := ts.c.Version(ctx, item)
	if errors.Is(err, client.ErrNotFound) {
		return teamFail(fmt.Errorf("%w: no team item %x in your scopes", client.ErrNotFound, item[:8]))
	}
	if err != nil {
		return teamFail(err)
	}
	scope := cv.Scope
	if !slices.Contains(st.ScopeAdmins(scope), me) {
		return teamFail(fmt.Errorf("%w: marking a decoy needs two admins of its scope", client.ErrNotAdmin))
	}
	ds, err := ts.c.Decoys(ctx, scope)
	if err != nil {
		return teamFail(err)
	}
	var applied *client.VerifiedSetting
	var pending []client.VerifiedSetting
	for j := range ds {
		switch {
		case ds[j].Setting.Item != item:
		case ds[j].Pending:
			pending = append(pending, ds[j])
		default:
			applied = &ds[j]
		}
	}
	seq, cur := uint64(0), false
	if applied != nil {
		if applied.Unverified && !applied.NoHistory {
			return teamFail(fmt.Errorf("%w: the item's decoy setting does not verify (%s); not building a change on it", client.ErrRefused, applied.Reason))
		}
		seq, cur = applied.Setting.Seq, applied.Setting.Decoy
	}
	if cur == mark {
		return teamFail(fmt.Errorf("%w: the setting changes nothing", client.ErrRefused))
	}
	next := proto.Setting{TeamID: ts.c.TeamID(), Kind: proto.SettingDecoy, Seq: seq + 1, LogSize: st.Seq, Scope: scope, Item: item, Decoy: mark}
	for _, p := range pending {
		if !p.Unverified && p.Setting.Seq == next.Seq {
			next.LogSize = p.Setting.LogSize // verified: at most this member's log size
		}
	}
	body := next.Marshal()
	for _, p := range pending {
		if p.Unverified || p.Setting.Seq != next.Seq {
			continue
		}
		if !bytes.Equal(p.Body, body) {
			return teamFail(fmt.Errorf("%w: another change is waiting: see coffer team decoys", client.ErrRefused))
		}
		if slices.Contains(p.Signers, me) {
			return teamFail(fmt.Errorf("%w: you signed this change already; a second admin of %s runs the same command", client.ErrSameAdmin, scope))
		}
	}
	label := itemLabel(ts, item, scope)
	change, reason := "change: mark as decoy", "mark a team item as a decoy: any use by a non-admin alerts the admins"
	if !mark {
		change, reason = "change: unmark decoy", "unmark a decoy team item (the scope's admins and the team admins are alerted)"
	}
	details := []string{change, "scope: " + scope, "item: " + hex.EncodeToString(item[:]), fmt.Sprintf("seq: %d", next.Seq)}
	if applied != nil && applied.NoHistory {
		details = append(details, "base: not verified ("+applied.Reason+")")
	}
	if err := s.teamConfirm(ctx, v, r, label, reason, details...); err != nil {
		return s.teamRefuse(ts, closes, r, "team-decoy-set", label, hex.EncodeToString(item[:]), err)
	}
	res, err := ts.c.SignSetting(ctx, next)
	if err != nil {
		return s.teamRefuse(ts, closes, r, "team-decoy-set", label, hex.EncodeToString(item[:]), err)
	}
	err = s.teamCommit(ts, closes, func(v *vault.Vault) error {
		e := event(audit.KindTeamLog, &r)
		e.Item, e.ItemID, e.Decision = label, hex.EncodeToString(item[:]), "allow"
		e.Method = hw.CleanText(fmt.Sprintf("team-decoy-set seq %d: %s; signed %d of %d (applied %v)", next.Seq,
			strings.TrimPrefix(change, "change: "), res.Have, res.Need, res.Applied))
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(map[string]any{"applied": res.Applied, "have": res.Have, "need": res.Need, "seq": next.Seq})
}

// ---- rotation lists (P6-16) ----

// RotateFlagInfo is one entry of a rotation list (team-rotate-list): an
// item version (its name where known here, else only its id), its scope,
// why it is listed (Reason, in words), the member it is about (its name
// and fingerprint from the log's key history, removed members included;
// only its key id when this vault never saw its key), when (Unix
// seconds: the release, or the removal), the item's current version, and
// Resolved when a newer version was written (re-versioned).
type RotateFlagInfo struct {
	Item        string `json:"item"`
	Name        string `json:"name,omitempty"`
	V           uint64 `json:"v"`
	Scope       string `json:"scope"`
	Reason      string `json:"reason"`
	MemberID    string `json:"member_id"`
	Member      string `json:"member,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Time        int64  `json:"time"`
	Current     uint64 `json:"current"`
	Resolved    bool   `json:"resolved,omitempty"`
}

// rotateReason is a flag's reason in words.
func rotateReason(r uint8) string {
	switch r {
	case 0:
		return "released in the last 90 days"
	case chain.FlagReleased:
		return "released to a removed member"
	case chain.FlagAdminReleased:
		return "released to a removed admin"
	case chain.FlagAdminK1:
		return "written while k was 1, and its admin lost the role"
	case chain.FlagGroupGrant:
		return "granted to a group the member left"
	}
	return fmt.Sprintf("reason %d", r)
}

// opTeamRotateList (P6-16): Args scope (optional: one scope; else every
// scope the caller administers), all ("true": the re-versioned flags
// too) and released ("true": instead, every version released in the last
// 90 days, the emergency stop's list). The server lists only the scopes
// the caller administers (a team admin: all); a scope asked for that the
// caller does not administer on its verified state is refused. Nothing
// is signed or prompted.
func (s *Server) opTeamRotateList(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	req := proto.RotateListReq{Scope: q.Args["scope"]}
	for name, dst := range map[string]*bool{"all": &req.All, "released": &req.Released} {
		switch q.Args[name] {
		case "", "false":
		case "true":
			*dst = true
		default:
			return fail(badRequest("%s: true or false", name))
		}
	}
	if req.All && req.Released {
		return fail(badRequest("all and released: one or the other"))
	}
	if sc := req.Scope; sc != "" && !slices.Contains(adminScopes(st, ts.c.Keys().KeyID()), sc) {
		return teamFail(fmt.Errorf("%w: rotation lists are listed to the admins of their scope", client.ErrNotAdmin))
	}
	l, err := ts.c.RotateList(ctx, req)
	if err != nil {
		return teamFail(err)
	}
	names := ts.c.Names()
	out := []RotateFlagInfo{}
	for _, f := range l {
		info := RotateFlagInfo{Item: hex.EncodeToString(f.Item[:]), Name: hw.CleanText(names[f.Item]), V: f.V, Scope: hw.CleanText(f.Scope),
			Reason: rotateReason(f.Reason), MemberID: hex.EncodeToString(f.Member[:]), Time: f.Time, Current: f.Current, Resolved: f.Resolved()}
		if p, n, ok := ts.c.Member(f.Member); ok {
			info.Member, info.Fingerprint = hw.CleanText(n), identity.Fingerprint(st.TeamID, p)
		}
		out = append(out, info)
	}
	return okData(out)
}

// ---- signed audit reports (Task 11) ----

// MaxReportSize is the largest report team-report makes: what
// team-report-verify takes (as a request's Secret, maxRequestSecret), so
// no report is written that this agent cannot verify (T11-3). A larger one
// is refused with client.ErrReportTooLarge ("narrow it with --since").
const MaxReportSize = maxRequestSecret

// reportLimit is MaxReportSize (a var for tests).
var reportLimit = MaxReportSize

// reportFilter is the chain filter of a team-report request: Arg by
// (item, member or scope) and ref (an item id, a member's name or key id,
// a scope's name), and since (seconds back from now; "" or 0: all).
func reportFilter(st *teamlog.State, now time.Time, args map[string]string) (chain.Filter, error) {
	var f chain.Filter
	ref := args["ref"]
	switch args["by"] {
	case "item":
		id, err := parseItemID(ref)
		if err != nil {
			return f, err
		}
		f.By, f.Item = chain.ByItem, id
	case "member":
		id, ok := memberKey(st, ref)
		if !ok {
			return f, badRequest("ref: no member %q", hw.CleanText(ref))
		}
		f.By, f.Member = chain.ByMember, id
	case "scope":
		if ref == "" {
			return f, badRequest("ref: a scope")
		}
		f.By, f.Scope = chain.ByScope, ref
	default:
		return f, badRequest("by: item, member or scope")
	}
	if sv := args["since"]; sv != "" && sv != "0" {
		n, err := strconv.ParseInt(sv, 10, 64)
		if err != nil || n <= 0 || n > 100*365*24*3600 {
			return f, badRequest("since: a number of seconds")
		}
		f.Since = now.Unix() - n
	}
	if _, err := chain.UnmarshalFilter(f.Marshal()); err != nil {
		return f, badRequest("ref: %v", err)
	}
	return f, nil
}

// opTeamReport makes a signed report (client.Report) of the chain records
// one filter selects (reportFilter) that the caller may read, after a
// sync (once more if the server's head moved past it meanwhile). A caller
// who is neither a team admin nor an admin of some scope is refused before
// any request (F25). No presence prompt: the report holds what this
// member may read anyway; it is audited (team-log). Data: the report's
// bytes (base64; ReportCounts counts them).
func (s *Server) opTeamReport(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, closes, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	st := ts.c.State()
	if st == nil {
		return teamFail(client.ErrNoHead)
	}
	me := ts.c.Keys().KeyID()
	if !st.TeamAdmins[me] && len(adminScopes(st, me)) == 0 {
		return teamFail(fmt.Errorf("%w: reports are made by team admins and scope admins", client.ErrNotAdmin))
	}
	f, err := reportFilter(st, ts.c.Now(), q.Args)
	if err != nil {
		return fail(err)
	}
	var rep []byte
	for try := 0; ; try++ {
		if _, err = s.teamSyncNow(ctx, ts, &r); err != nil {
			return teamFail(err)
		}
		rep, err = ts.c.ReportWithin(ctx, f, reportLimit)
		if !errors.Is(err, client.ErrReportStale) || try == 2 {
			break
		}
	}
	if err != nil {
		return teamFail(err)
	}
	n, alerts, _ := ReportCounts(rep)
	err = s.teamCommit(ts, closes, func(*vault.Vault) error {
		e := event(audit.KindTeamLog, &r)
		e.Decision = "allow"
		e.Method = hw.CleanText(fmt.Sprintf("report by=%s ref=%s records=%d alerts=%d", q.Args["by"], q.Args["ref"], n, alerts))
		return s.appendKeyed(e)
	})
	if err != nil {
		return teamFail(err)
	}
	return okData(rep)
}

// ReportCounts is how many chain records and, apart, how many alerts
// about members the signed report b holds, and its head's log size (zeros
// for what does not decode).
func ReportCounts(b []byte) (records, alerts int, logSize uint64) {
	sg, err := wire.UnmarshalSigned(b)
	if err != nil {
		return 0, 0, 0
	}
	body, err := proto.UnmarshalReportBody(sg.Body)
	if err != nil {
		return 0, 0, 0
	}
	recs, batches := body.Flat()
	records = len(recs)
	for _, rb := range batches {
		alerts += len(rb.Alerts)
	}
	if ch, err := proto.UnmarshalCoSigned(body.Head); err == nil {
		logSize = ch.Head.Size
	}
	return records, alerts, logSize
}

// ReportLine is one record of a verified report: its index in the chain,
// time (Unix seconds), kind, actor and subject (names where this vault
// knows them, else key ids; "server" for the log node), scope, item (name
// where known, and id), version and grant (id, or "").
type ReportLine struct {
	Index   uint64 `json:"index"`
	Time    int64  `json:"time"`
	Kind    string `json:"kind"`
	Actor   string `json:"actor"`
	Subject string `json:"subject,omitempty"`
	Scope   string `json:"scope,omitempty"`
	Item    string `json:"item,omitempty"`
	ItemID  string `json:"item_id,omitempty"`
	V       uint64 `json:"v,omitempty"`
	Grant   string `json:"grant,omitempty"`
}

// ReportAlert is an alert, a lost or changed alert batch, or an overflow
// count of a verified report: an alert or a count proven in its batch's
// chain record (T11-5), a gap the server's word (client.VerifiedReport).
type ReportAlert struct {
	Batch    uint64 `json:"batch"`
	Gap      string `json:"gap,omitempty"` // "lost" or "changed"
	Time     int64  `json:"time,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Scope    string `json:"scope,omitempty"`
	ItemID   string `json:"item_id,omitempty"`
	Note     string `json:"note,omitempty"`
	Overflow string `json:"overflow,omitempty"` // "RULE: N not named"
}

// ReportCapped is a by-item report's events of one member on one
// version past the per-version caps (T12-5): K of them, in the member's
// by-member report; Index is the first one's chain index (proven).
type ReportCapped struct {
	Member string `json:"member"`
	V      uint64 `json:"v"`
	K      uint64 `json:"k"`
	Index  uint64 `json:"index"`
}

// ReportInfo is a verified report: its signer, when it was made, the
// head's log size and the chain's size there, the pages the server
// signed, the records, the capped rows and the alerts.
type ReportInfo struct {
	Signer    string         `json:"signer"`
	SignerID  string         `json:"signer_id"`
	Made      int64          `json:"made"`
	LogSize   uint64         `json:"log_size"`
	ChainSize uint64         `json:"chain_size"`
	Pages     int            `json:"pages"`
	Records   []ReportLine   `json:"records"`
	Capped    []ReportCapped `json:"capped,omitempty"`
	Alerts    []ReportAlert  `json:"alerts,omitempty"`
}

// opTeamReportVerify checks a report (Secret: its bytes) offline against
// the log this vault verified (client.VerifyReport; once more after a sync
// when the report's head is ahead of it) and returns what it holds
// (ReportInfo).
func (s *Server) opTeamReportVerify(ctx context.Context, r policy.Requester, q *Request) Response {
	ts, _, _, err := s.teamBegin(r, q)
	if err != nil {
		return teamFail(err)
	}
	var rep []byte // not a secret: a copy out of the request's box
	if err := q.withSecret(func() error { rep = bytes.Clone(q.Secret); return nil }); err != nil {
		return teamFail(err)
	}
	if len(rep) == 0 {
		return fail(badRequest("the report's bytes"))
	}
	v, err := ts.c.VerifyReport(rep)
	if errors.Is(err, client.ErrReportStale) {
		if _, err = s.teamSyncNow(ctx, ts, &r); err != nil {
			return teamFail(err)
		}
		v, err = ts.c.VerifyReport(rep)
	}
	if err != nil {
		return teamFail(err)
	}
	return okData(reportInfo(v, ts.c.MemberName))
}

// reportInfo maps a verified report to what the agent returns: members
// by name (memberName for an alert's subject), or by hex id when no name
// is known.
func reportInfo(v client.VerifiedReport, memberName func([32]byte) string) ReportInfo {
	who := func(name string, id [32]byte) string {
		if id == ([32]byte{}) {
			return ""
		}
		if name != "" {
			return hw.CleanText(name)
		}
		return hex.EncodeToString(id[:])
	}
	out := ReportInfo{Signer: who(v.SignerName, v.Signer), SignerID: hex.EncodeToString(v.Signer[:]), Made: v.Made.Unix(),
		LogSize: v.Head.Size, ChainSize: v.ChainSize, Pages: v.Pages, Records: []ReportLine{}}
	for _, rec := range v.Records {
		l := ReportLine{Index: rec.Index, Time: rec.Time, Kind: rec.Kind.String(), Actor: who(rec.ActorName, rec.Actor),
			Subject: who(rec.SubjectName, rec.Subject), Scope: hw.CleanText(rec.Scope), Item: hw.CleanText(rec.ItemName), V: rec.V}
		if rec.Item != ([16]byte{}) {
			l.ItemID = hex.EncodeToString(rec.Item[:])
		}
		if rec.Grant != ([16]byte{}) {
			l.Grant = hex.EncodeToString(rec.Grant[:])
		}
		out.Records = append(out.Records, l)
	}
	for _, c := range v.Capped {
		out.Capped = append(out.Capped, ReportCapped{Member: who(c.MemberName, c.First.Actor), V: c.First.V, K: c.K, Index: c.Index})
	}
	for _, b := range v.Batches {
		switch b.Gap {
		case proto.GapLost:
			out.Alerts = append(out.Alerts, ReportAlert{Batch: b.Index, Gap: "lost"})
		case proto.GapChanged:
			out.Alerts = append(out.Alerts, ReportAlert{Batch: b.Index, Gap: "changed"})
		}
		for _, a := range b.Alerts {
			ra := ReportAlert{Batch: b.Index, Time: a.Time, Rule: proto.RuleName(a.Rule), Subject: who(memberName(a.Subject), a.Subject),
				Scope: hw.CleanText(a.Scope), Note: hw.CleanText(a.Note)}
			if a.Item != ([16]byte{}) {
				ra.ItemID = hex.EncodeToString(a.Item[:])
			}
			out.Alerts = append(out.Alerts, ra)
		}
		for _, rule := range slices.Sorted(maps.Keys(b.Overflow)) {
			out.Alerts = append(out.Alerts, ReportAlert{Batch: b.Index, Overflow: fmt.Sprintf("%s: %d not named", proto.RuleName(rule), b.Overflow[rule])})
		}
	}
	return out
}
