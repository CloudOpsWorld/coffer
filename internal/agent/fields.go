package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/totp"
	"coffer/internal/vault"
)

// fieldReq is one request to release a field's value.
type fieldReq struct {
	nameOrID, field string          // field "": the type's Main field
	kind, action    string          // audit Kind / Action ("": derived, see releaseAction)
	keyFP           string          // ssh-sign: the key fingerprint, recorded in Key
	use             policy.Use      // Action/Reason/Detail ("": derived); Graceable only for ssh-sign
	note            string          // appended to the audit Method (e.g. the session binding)
	hasLock         bool            // the request carries an item lock password (for a locked field)
	req             *Request        // the request, whose secret holds that password (withSecret)
	purpose         string          // "" | purposeGit
	wantKind        vault.FieldKind // "": any; else the field must be of this kind (refused before the prompt) and field "" is the first one of it
	host            string          // ssh-sign: the bound destination host key ("" = unbound), for an unlock request
	forwarded       bool            // ssh-sign: a forwarded connection
	appOnce         bool            // a one-use unlock through the app (desktop spec §10): its entries say so
}

// purposeGit is the reveal-field purpose of the git credential helper: the
// release is audited as a git-credential, the field is gitField's, and a
// locked one is refused (git cannot carry a lock password).
const purposeGit = "git-credential"

// channelName names the caller channel of q in refusal texts.
func channelName(q fieldReq) string {
	if q.purpose == purposeGit {
		return "git"
	}
	return "ssh"
}

// gitField is the field of it that git is given: a login's password or an
// api-token's token. ok is false when git cannot be given it; why then says
// why ("password is locked", "has no password"; "" for an item type git
// does not use). field is the field's name, also when not ok.
func gitField(it vault.Item) (field string, ok bool, why string) {
	switch it.Type {
	case vault.TypeLogin:
		field = vault.FieldPassword
	case vault.TypeAPIToken:
		field = vault.FieldToken
	default:
		return "", false, ""
	}
	f, has := it.Field(field)
	switch {
	case !has:
		return field, false, "has no " + field
	case f.Level == vault.LevelLocked:
		return field, false, field + " is locked"
	}
	return field, true, ""
}

// errNoField is the answer for a field the item does not have (ruling P2:
// "not found: item has no field \"x\"" on the wire). Field names are
// checked (vault.ValidFieldName) before they reach it.
func errNoField(field string) error {
	if field == "" {
		return fmt.Errorf("%w: item has no main field", ErrNotFound)
	}
	return fmt.Errorf("%w: item has no field %q", ErrNotFound, field)
}

// releaseAction derives what releasing field name of it means: the policy
// action (a reveal or copy of an ssh-key's private key is an export: never
// covered by a signing grant, always prompted as such), the audit action
// and the prompt reason.
func releaseAction(q fieldReq, it vault.Item, name string) (polAction, auditAction, reason string) {
	export := it.Type == vault.TypeSSHKey && name == vault.FieldPrivateKey
	switch {
	case q.kind == audit.KindSSHSign:
		polAction, auditAction = policy.ActionSign, audit.ActionSSHSign
	case q.action == audit.ActionCopy && export:
		polAction, auditAction, reason = policy.ActionExport, audit.ActionCopy, "EXPORT private key"
	case q.action == audit.ActionCopy:
		polAction, auditAction, reason = policy.ActionCopy, audit.ActionCopy, "copy field"
	case export:
		polAction, auditAction, reason = policy.ActionExport, audit.ActionExport, "EXPORT private key"
	default:
		polAction, auditAction, reason = policy.ActionReveal, audit.ActionReveal, "reveal field"
	}
	if q.action != "" {
		auditAction = q.action
	}
	if q.use.Action != "" {
		polAction = q.use.Action
	}
	if q.use.Reason != "" {
		reason = q.use.Reason
	}
	return polAction, auditAction, reason
}

// useField releases one field of an item for requester r (the caller wipes
// the value). Per level:
//   - plain: answered under s.mu with no prompt and no audit entry (ruling
//     P7: plain values are shown by list and show anyway); this covers
//     plain file bytes. An ssh-sign never takes this path: every signature
//     is confirmed (or graced) and recorded.
//   - secret: the policy gate (grace, presence) with s.mu released, then a
//     re-check of the item (B-07), RevealField and a keyed audit entry.
//   - locked (spec §5 Q5): without a lock password ErrLockPasswordRequired
//     (no prompt; a rate-limited unkeyed refusal entry); while the item is backed off or
//     blocked ErrLockedOut (on record); else the policy gate with
//     Use.Locked (never graced, "LOCKED " reason), then revealLocked:
//     entry A, the lock password under lockKDFMu, entry B.
//
// A request certain to fail (no such item or field) is refused before any
// prompt, on record (rate-limited, unkeyed). With check,
// the value is handed to check (s.mu held) and wiped, never returned; the
// allow entry is written only if check succeeds, a denied entry with
// check's decision otherwise. Nothing is released if the audit entry
// cannot be written.
func (s *Server) useField(ctx context.Context, r policy.Requester, q fieldReq, check SecretCheck) (_ vault.Item, _ []byte, retErr error) {
	s.lockMu()
	s.expireIdleLocked()
	// The attempted action, for refusals before the item is resolved (the
	// export of an ssh-key's private key needs the item: releaseAction).
	attempted := q.action
	switch {
	case attempted != "":
	case q.kind == audit.KindSSHSign:
		attempted = audit.ActionSSHSign
	default:
		attempted = audit.ActionReveal
	}
	if s.v == nil {
		e := event(audit.KindDenied, &r)
		e.Item, e.Decision, e.Method, e.Key = q.nameOrID, "locked", q.kind, q.keyFP
		e.Field, e.Action = q.field, attempted
		s.lockedRefusal(e)
		s.mu.Unlock()
		return vault.Item{}, nil, ErrLocked
	}
	if q.nameOrID == "" { // the SSH agent audits locked attempts with ""; never resolve it
		s.mu.Unlock()
		return vault.Item{}, nil, vault.ErrNotFound
	}
	v, epoch := s.v, s.epoch
	s.touchLocked()
	it, err := getUser(v, q.nameOrID)
	if err == nil && q.kind == audit.KindSSHSign && it.Type != vault.TypeSSHKey {
		err = vault.ErrNotFound
	}
	if err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			// Probing is on record (B-08).
			s.refusedUnpromptedField(r, "not-found", q.kind, q.nameOrID, q.field, attempted, nil)
		}
		s.mu.Unlock()
		return vault.Item{}, nil, err
	}
	name := q.field
	if q.purpose == purposeGit {
		var ok bool
		var why string
		if name, ok, why = gitField(it); !ok && why == "" {
			err := fmt.Errorf("%w: item is not a login or api-token", ErrNotFound)
			s.refusedUnpromptedItem(r, "not-git-item", q.kind, it.Name, it.ID, "", audit.ActionGitCredential, err)
			s.mu.Unlock()
			return vault.Item{}, nil, err
		}
	} else if name == "" && q.wantKind != "" {
		for _, f := range it.Fields {
			if f.Kind == q.wantKind {
				name = f.Name
				break
			}
		}
		if name == "" {
			err := fmt.Errorf("%w: item has no %s field", ErrNotFound, q.wantKind)
			s.refusedUnpromptedItem(r, "no-field", q.kind, it.Name, it.ID, "", attempted, err)
			s.mu.Unlock()
			return vault.Item{}, nil, err
		}
	} else if name == "" {
		ti, _ := vault.TypeOf(it.Type)
		name = ti.Main
	}
	polAction, auditAction, reason := releaseAction(q, it, name)
	f, ok := it.Field(name)
	if name == "" || !ok {
		// Refused before the prompt (ruling c5): e.g. a migrated v1 item
		// whose secret was empty has no Main field.
		err := errNoField(name)
		s.refusedUnpromptedField(r, "no-field", q.kind, it.Name, name, auditAction, err)
		s.mu.Unlock()
		return vault.Item{}, nil, err
	}
	if q.wantKind != "" && f.Kind != q.wantKind {
		err := badRequest("field %q is not a %s field", name, q.wantKind)
		s.refusedUnpromptedItem(r, "wrong-kind", q.kind, it.Name, it.ID, name, auditAction, err)
		s.mu.Unlock()
		return vault.Item{}, nil, err
	}
	locked := f.Level == vault.LevelLocked
	channel := q.kind == audit.KindSSHSign || q.purpose == purposeGit
	switch {
	case locked && channel && it.AppUnlock:
		// One-use unlock through the app (desktop spec §10): hold the
		// request for the app's answer, whose request then carries the
		// lock password; the release below runs as for any locked field.
		if err := s.lockGateLocked(it.ID); err != nil {
			s.refusedUnpromptedItem(r, lockDecision(err), q.kind+"; app-unlock-once", it.Name, it.ID, name, auditAction, err)
			s.mu.Unlock()
			return vault.Item{}, nil, err
		}
		app, finish, err := s.holdForApp(ctx, r, &q, it, name, auditAction, v)
		if err != nil {
			s.mu.Unlock()
			return vault.Item{}, nil, err
		}
		defer func() { retErr = finish(retErr) }()
		if s.v != v || s.epoch != epoch || v.Wiped() {
			s.mu.Unlock()
			return vault.Item{}, nil, ErrLocked
		}
		if cur, err := v.Get(it.ID); err != nil || cur.ID != it.ID || cur.Version != it.Version {
			s.refusedUnpromptedItem(r, "revoked", q.kind+"; app-unlock-once", it.Name, it.ID, name, auditAction, nil)
			s.mu.Unlock()
			return vault.Item{}, nil, ErrConflict // edited while held (B-07): no prompt
		}
		q.req, q.hasLock = app, true
	case locked && channel:
		// Channels that cannot carry a lock password (the SSH agent, git)
		// never release a locked field: refused before any prompt, on
		// record, whatever the caller did before.
		err := fmt.Errorf("%w: the %s is locked with an item lock; %s cannot be given it", ErrItemLocked, name, channelName(q))
		s.refusedUnpromptedItem(r, "item-locked", q.kind, it.Name, it.ID, name, auditAction, err)
		s.mu.Unlock()
		return vault.Item{}, nil, err
	case locked && !q.hasLock:
		// Certain to fail and decidable without secrets: refused before the
		// prompt, on record (ruling c4).
		s.refusedUnpromptedItem(r, decisionLockPasswordRequired, q.kind, it.Name, it.ID, name, auditAction, nil)
		s.mu.Unlock()
		return vault.Item{}, nil, ErrLockPasswordRequired
	case locked:
		if err := s.lockGateLocked(it.ID); err != nil {
			s.refusedUnpromptedItem(r, lockDecision(err), q.kind, it.Name, it.ID, name, auditAction, err)
			s.mu.Unlock()
			return vault.Item{}, nil, err
		}
	case f.Level == vault.LevelPlain && q.kind != audit.KindSSHSign:
		val := f.Value // a copy (vault.Get clones plain values)
		if val == nil {
			val = []byte{}
		}
		s.mu.Unlock()
		return it, val, nil
	}
	u := q.use
	u.Action, u.Reason = polAction, reason
	if u.Detail == "" {
		u.Detail = name + " of"
	}
	u.Snap = s.gate.Snapshot(it.ID)
	if locked {
		u.Locked, u.Graceable = true, false // every use prompts (spec §5)
	}
	s.mu.Unlock()

	if r.Exe == "" {
		// Unidentified peer: never consult or record a grace grant (they are
		// keyed by exe); confirm every use.
		u.Graceable = false
		r.Exe = displayExe(r)
	}
	method, aerr := s.gate.Authorize(s.presenceCtx(ctx, v), it, r, u) // may prompt: s.mu not held
	if s.afterAuthorize != nil {
		s.afterAuthorize()
	}
	if q.note != "" {
		method += "; " + q.note
	}

	s.lockMu()
	defer s.mu.Unlock()
	denied := func(decision string) audit.Event {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, decision, q.kind, q.keyFP
		e.Field, e.Action = name, auditAction
		if q.appOnce {
			e.Method += "; app-unlock-once"
		}
		return e
	}
	if s.v == nil || s.epoch != epoch || errors.Is(aerr, policy.ErrLocked) {
		s.auditBestEffort(denied("locked"))
		return vault.Item{}, nil, ErrLocked
	}
	s.touchLocked()
	if aerr == nil {
		if cur, err := v.Get(it.ID); err != nil || cur.ID != it.ID || cur.Version != it.Version {
			aerr = policy.ErrRevoked // changed since it was read (B-07)
		}
	}
	if errors.Is(aerr, policy.ErrRevoked) {
		// The item was edited or deleted while the prompt was open: a
		// conflict (retry), not a presence failure (M-new-1).
		s.auditBestEffort(denied("revoked"))
		return vault.Item{}, nil, ErrConflict
	}
	if aerr != nil {
		e := denied("denied")
		var ret error = ErrDenied
		var le *hw.LockoutError
		if errors.As(aerr, &le) {
			e.Decision, ret = "lockout", aerr
		} else if errors.Is(aerr, hw.ErrUnavailable) {
			e.Decision, ret = "unavailable", ErrPresenceUnavailable
			if ctx.Err() == nil {
				presenceUnavailable(aerr)
			}
		}
		s.auditBestEffort(e)
		return vault.Item{}, nil, ret
	}
	if locked {
		secret, err := s.revealLocked(v, epoch, r, q, it, name, auditAction, method, check)
		if err != nil {
			return vault.Item{}, nil, err
		}
		return it, secret, nil
	}
	secret, err := v.RevealField(it.ID, name)
	if err != nil {
		e := denied("error")
		e.Method = q.kind + ": " + hw.CleanText(err.Error())
		s.auditBestEffort(e)
		return vault.Item{}, nil, err
	}
	if check != nil {
		dec, cerr := check(secret)
		secmem.Wipe(secret)
		secret = nil
		if cerr != nil {
			s.auditBestEffort(denied(dec))
			return vault.Item{}, nil, cerr
		}
	}
	e := event(q.kind, &r)
	e.Item, e.ItemID, e.Decision, e.Method, e.Key = it.Name, it.ID, "allow", method, q.keyFP
	e.Field, e.Action = name, auditAction
	if err := s.appendKeyedHolding(e, secret); err != nil { // a lock meanwhile wipes secret
		secmem.Wipe(secret)
		return vault.Item{}, nil, err
	}
	return it, secret, nil
}

// opReleaseField answers reveal-field and copy-field.
func (s *Server) opReleaseField(ctx context.Context, r policy.Requester, q *Request) Response {
	a := q.Args
	field := a["field"]
	purpose := a["purpose"]
	if a["name"] == "" || field != "" && vault.ValidFieldName(field) != nil ||
		purpose != "" && (purpose != purposeGit || field != "" || q.Op != "reveal-field") {
		return fail(ErrBadRequest)
	}
	var hasLock bool
	if err := q.withSecret(func() error {
		lock, newLock, err := lockParts(q) // a lock password for a locked field
		if err != nil || newLock != nil || purpose != "" && lock != nil {
			return ErrBadRequest
		}
		hasLock = lock != nil
		return nil
	}); err != nil {
		return fail(err)
	}
	fq := fieldReq{nameOrID: a["name"], field: field, kind: audit.KindReveal, hasLock: hasLock, req: q, purpose: purpose}
	if q.Op == "copy-field" {
		fq.action = audit.ActionCopy
	}
	if purpose == purposeGit {
		fq.action = audit.ActionGitCredential
		fq.use = policy.Use{Reason: "git credential"}
	}
	it, val, err := s.useField(ctx, r, fq, nil)
	if err != nil {
		return fail(err)
	}
	if field == "" {
		ti, _ := vault.TypeOf(it.Type)
		field = ti.Main
	}
	f, _ := it.Field(field)
	resp := okData(FieldInfo{Item: metaOf(it), Field: fieldMeta(it, f, false)})
	resp.Secret = val // wiped by serveConn after writing
	return resp
}

// opTOTP answers totp: the current code of a totp field. The seed is
// revealed (secret: presence; locked: presence, then the lock password)
// only inside useField's check, which turns it into the code and wipes it;
// it never leaves the agent. The code is the response's Secret; the audit
// entry (kind reveal, action totp) never holds it. A plain seed is, like
// any plain value, answered without a prompt or an entry (ruling P7).
func (s *Server) opTOTP(ctx context.Context, r policy.Requester, q *Request) Response {
	a := q.Args
	field := a["field"]
	if a["name"] == "" || field != "" && vault.ValidFieldName(field) != nil {
		return fail(ErrBadRequest)
	}
	var hasLock bool
	if err := q.withSecret(func() error {
		lock, newLock, err := lockParts(q)
		if err != nil || newLock != nil {
			return ErrBadRequest
		}
		hasLock = lock != nil
		return nil
	}); err != nil {
		return fail(err)
	}
	var code []byte
	var info TOTPInfo
	derive := func(seed []byte) (string, error) {
		k, err := totp.Parse(seed)
		if err != nil {
			return "error", errors.New("the stored seed is not a valid TOTP seed")
		}
		defer k.Wipe()
		now := time.Now
		if s.totpNow != nil {
			now = s.totpNow
		}
		var left time.Duration
		code, left = k.CodeBytes(now())
		info = TOTPInfo{SecondsLeft: int((left + time.Second - 1) / time.Second), Digits: k.Digits, Period: int(k.Period / time.Second)}
		return "", nil
	}
	fq := fieldReq{nameOrID: a["name"], field: field, kind: audit.KindReveal, action: audit.ActionTOTP,
		use: policy.Use{Reason: "show TOTP code"}, hasLock: hasLock, req: q, wantKind: vault.KindTOTP}
	_, seed, err := s.useField(ctx, r, fq, derive)
	if err == nil && seed != nil { // plain: no check ran
		_, err = derive(seed)
		secmem.Wipe(seed)
	}
	if err != nil {
		secmem.Wipe(code)
		return fail(err)
	}
	resp := okData(info)
	resp.Secret = code // wiped by serveConn after writing
	return resp
}

// opList answers list, narrowed by the optional args type, tag and text
// (see ListFilter). Text never looks at secret or locked values (they are
// not in the vault's Items) nor at file bytes.
func (s *Server) opList(v *vault.Vault, _ *policy.Requester, q *Request) Response {
	typ := q.Args["type"]
	if t, ok := vault.LegacyType(typ); ok {
		typ = string(t)
	}
	tag, text := q.Args["tag"], strings.ToLower(q.Args["text"])
	items := v.Items()
	out := make([]ItemMeta, 0, len(items))
	for _, it := range items {
		if vault.IsInternalType(it.Type) || typ != "" && string(it.Type) != typ || tag != "" && !slices.Contains(it.Tags, tag) ||
			text != "" && !matchesText(it, text) {
			continue
		}
		out = append(out, metaOf(it))
	}
	return okData(out)
}

// matchesText reports whether lower-case text is a substring of it's name,
// a tag or a plain non-file value, case-insensitively.
func matchesText(it vault.Item, text string) bool {
	has := func(s string) bool { return strings.Contains(strings.ToLower(s), text) }
	if has(it.Name) || slices.ContainsFunc(it.Tags, has) {
		return true
	}
	for _, f := range it.Fields {
		if f.Level == vault.LevelPlain && f.Kind != vault.KindFile && has(string(f.Value)) {
			return true
		}
	}
	return false
}

// opTypes answers types: the catalogue (no vault needed).
func opTypes() Response {
	var out []TypeMeta
	for _, ti := range vault.Catalogue() {
		tm := TypeMeta{Type: string(ti.Type), Main: ti.Main}
		for _, f := range ti.Fields {
			tm.Fields = append(tm.Fields, FieldMeta{Name: f.Name, Kind: string(f.Kind), Level: string(f.Level)})
		}
		out = append(out, tm)
	}
	return okData(out)
}

// getUser looks an item up for a public op (get, show, put by id, delete,
// lock, history): internal items (the team identity, team grants) are not
// found by name or id (carry-forward N3); only the team module reads and
// writes them.
func getUser(v *vault.Vault, nameOrID string) (vault.Item, error) {
	it, err := v.Get(nameOrID)
	if err == nil && vault.IsInternalType(it.Type) {
		return vault.Item{}, vault.ErrNotFound
	}
	return it, err
}
