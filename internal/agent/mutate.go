package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"coffer/internal/audit"
	"coffer/internal/backup"
	"coffer/internal/hw"
	"coffer/internal/policy"
	"coffer/internal/secmem"
	"coffer/internal/store"
	"coffer/internal/transfer"
	"coffer/internal/vault"
)

// Every mutating op (put, delete, item-lock-set/change/remove, backup,
// passwd, rotate-recovery, rekey, enroll-approve, device-upgrade) runs as:
//  1. validate the arguments (no prompt for a request rejected anyway);
//  2. under s.mu: resolve the target item and build the exact change (for
//     put, the final item), so the prompt names the STORED item and lists
//     what changes; remember the item's id and version;
//  3. presence confirmation with s.mu released (the prompt goes through
//     hw.SanitizePrompt with policy.Clean); passwd then also prepares the
//     new passphrase (KDF, device backend call, which may prompt) here,
//     still without s.mu, as `use` does for its prompt, and
//     device-upgrade checks the passphrase and enrolls the new device key.
//     On a prompting backend (Windows Hello, Secure Enclave) these ops so
//     show two OS dialogs: the presence confirmation, then the backend's
//     own key prompt. They are not merged (Task 2 minor): the confirmation
//     names the change and is audited as such, the backend prompt
//     authorizes the key operation; folding one into the other would
//     either drop the named confirmation or make the backend's prompt the
//     only (unaudited) approval. Both are rare, deliberate admin ops;
//  4. under s.mu: re-check the lock epoch and the item's id+version (a
//     concurrent change aborts with ErrConflict, nothing applied), then
//     apply, Save and audit. Refusals are audited. A change that derives
//     an item-lock key (a put touching or creating a lock, the item-lock
//     ops) continues in mutateLocked, which releases s.mu across the
//     derivation (see itemlock.go).
//
// Partial failure: if a step fails after the vault changed in memory, the
// vault is locked without saving (discardLocked), so a change the user was
// told failed can never reach disk on a later Save. Once a change is on
// disk, an audit failure is reported in Data.audit_error, not as Err.

const maxGraceMinutes = 1440

// validArgs checks a mutating request's arguments before anything else:
// ErrBadRequest (for put with a detail) if they are malformed.
func validArgs(q *Request) error {
	switch q.Op {
	case "put":
		if !validPutArgs(q.Args) {
			return ErrBadRequest
		}
		pf, err := parsePut(q) // field list and values: parsed again by plan
		if err != nil {
			return err
		}
		return checkNewLockPassword(pf.newLockPass, pf.lockPass)
	case opLockSet, opLockChange, opLockRemove:
		return validLockArgs(q)
	}
	if !validOtherArgs(q) {
		return ErrBadRequest
	}
	return nil
}

func validPutArgs(a map[string]string) bool {
	if p := a["policy"]; p != "" && p != vault.PolicyConfirm && p != vault.PolicyGrace {
		return false
	}
	g, hasG := a["grace-minutes"]
	if hasG {
		if n, err := strconv.Atoi(g); err != nil || n < 1 || n > maxGraceMinutes {
			return false
		}
	}
	if a["id"] == "" && (a["name"] == "" || a["type"] == "") {
		return false
	}
	return a["id"] != "" || a["policy"] != vault.PolicyGrace || hasG // a new grace item needs its window
}

// badRequest is ErrBadRequest with a detail (never a value).
func badRequest(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrBadRequest}, args...)...)
}

// putFields is a put's parsed field list (nil: unchanged), values and item
// lock passwords (they alias the request's Secret, which is wiped once the
// request is done; an empty password counts as none).
type putFields struct {
	list                  []vault.Field
	values                map[string][]byte
	lockPass, newLockPass []byte
}

// parsePut parses a put's field list ("fields", "field.NAME",
// "filename.NAME") and its parts. Names must pass vault.ValidFieldName,
// kinds and levels must be known, and every part must be a value
// ("value.NAME") or an item lock password ("lock", "new-lock").
func parsePut(q *Request) (putFields, error) {
	a := q.Args
	var pf putFields
	listed := map[string]bool{}
	if names, ok := a[argFields]; ok {
		pf.list = []vault.Field{}
		if names != "" {
			for _, n := range strings.Split(names, ",") {
				if err := vault.ValidFieldName(n); err != nil {
					return pf, badRequest("field %q: %v", n, err)
				}
				if listed[n] {
					return pf, badRequest("duplicate field %q", n)
				}
				listed[n] = true
				spec := strings.Split(a[fieldPrefix+n], ":")
				if len(spec) < 2 || len(spec) > 3 {
					return pf, badRequest("field %q needs KIND:LEVEL[:FROM]", n)
				}
				f := vault.Field{Name: n, Kind: vault.FieldKind(spec[0]), Level: vault.Level(spec[1]),
					FileName: a[fileNamePrefix+n]}
				if !f.Kind.Valid() {
					return pf, badRequest("field %q: unknown kind %q", n, spec[0])
				}
				if !f.Level.Valid() {
					return pf, badRequest("field %q: unknown level %q", n, spec[1])
				}
				if len(spec) == 3 {
					if err := vault.ValidFieldName(spec[2]); err != nil {
						return pf, badRequest("field %q: from %q: %v", n, spec[2], err)
					}
					f.From = spec[2]
				}
				if f.FileName != "" && f.Kind != vault.KindFile {
					return pf, badRequest("field %q: only file fields have a file name", n)
				}
				pf.list = append(pf.list, f)
			}
		}
	}
	for k := range a {
		n, ok := strings.CutPrefix(k, fieldPrefix)
		if !ok {
			n, ok = strings.CutPrefix(k, fileNamePrefix)
		}
		if ok && !listed[n] {
			return pf, badRequest("argument %q names no listed field", k)
		}
	}
	if len(q.Secret) > 0 {
		parts, ok := decodeParts(q.Secret)
		if !ok {
			return pf, badRequest("malformed values")
		}
		pf.values = make(map[string][]byte, len(parts))
		for name, val := range parts {
			n, ok := strings.CutPrefix(name, partValuePrefix)
			switch {
			case name == partLock:
				pf.lockPass = nonEmpty(val)
				continue
			case name == partNewLock:
				pf.newLockPass = nonEmpty(val)
				continue
			case !ok:
				return pf, badRequest("unknown part %q", name)
			}
			if err := vault.ValidFieldName(n); err != nil {
				return pf, badRequest("value for %q: %v", n, err)
			}
			pf.values[n] = val
		}
		if err := lockPartsBounded(pf.lockPass, pf.newLockPass); err != nil {
			return pf, err
		}
	}
	return pf, nil
}

func validOtherArgs(q *Request) bool {
	a := q.Args
	switch q.Op {
	case "delete":
		return a["name"] != ""
	case "backup":
		return a["out"] != "" && filepath.IsAbs(a["out"])
	case "passwd":
		cur, next, ok := decodePair(q.Secret) // current, new (P2)
		return ok && len(cur) > 0 && len(next) > 0
	case "device-upgrade", "rotate-recovery": // Secret: the current passphrase (P2)
		return len(q.Secret) > 0
	case "device-pin":
		pass, pin, ok := decodePair(q.Secret)
		return ok && len(pass) > 0 && len(pin) >= MinPINLen && len(pin) <= MaxPINLen
	case "rekey":
		return true
	case opAppUnlock:
		return a["name"] != "" && (a["on"] == "true" || a["on"] == "false") && len(q.Secret) == 0 && len(a) == 2
	case "enroll-approve":
		if _, _, err := transfer.DecodeCode(a["code"]); err != nil {
			return false
		}
		return a["out"] != "" && filepath.IsAbs(a["out"])
	}
	return false
}

// change is a resolved mutation: what the prompt shows and what to apply.
//
// The OS prompts cut Reason at hw.PromptReasonMax (48 UTF-16 units) and
// the item text at the room left (B-04): reason holds fixed, short words,
// the security-relevant first; every requester-chosen text (a new name, an
// output path) goes at the end of item, which is the part that is cut.
type change struct {
	item, reason string
	name         string // the item's name for audit entries, when item says more ("": item)
	id           string // target item ("" for vault-wide ops and new items)
	fingerprint  string // enroll-approve: the request's fingerprint
	version      uint64
	put          vault.Item        // final item for put
	values       map[string][]byte // put: the new values (aliasing the request's Secret)
	summary      string            // put, item-lock ops: the full change, for the audit Method
	action       string            // put: the audit Action (putAction); item-lock ops: theirs
	field        string            // put: the audit Field (putAction); item-lock-set: the one field

	// Item locks (itemlock.go). The passwords alias the request's Secret.
	lockPass, newLockPass []byte
	lockFields            []string // item-lock-set
	derive                bool     // an item-lock key is derived: mutateLocked
	lockOld               bool     // the item's current lock password is checked
	lockNew               bool     // put: creates the item's lock (recorded as lock-set too)
	oldLocked             []string // put with lockOld: the item's locked fields before it
}

// auditItem is the item name audit entries of ch record.
func (ch change) auditItem() string {
	if ch.name != "" {
		return ch.name
	}
	return ch.item
}

// plan resolves q against the unlocked vault (s.mu held).
func (s *Server) plan(v *vault.Vault, q *Request) (change, error) {
	a := q.Args
	switch q.Op {
	case "put":
		pf, err := parsePut(q)
		if err != nil {
			return change{}, err
		}
		var cur vault.Item
		if id := a["id"]; id != "" {
			c, err := getUser(v, id)
			if err != nil || c.ID != id {
				return change{}, vault.ErrNotFound
			}
			cur = c
		}
		fin, err := mergeItem(cur, a, pf.list)
		if err != nil {
			return change{}, err
		}
		action, field := putAction(cur, fin)
		if err := s.checkPut(v, cur, fin, pf); err != nil {
			// The refusal records what was attempted (audit table).
			return change{action: action, field: field, id: cur.ID}, err
		}
		hasLocked := slices.ContainsFunc(fin.Fields, func(f vault.Field) bool { return f.Level == vault.LevelLocked })
		ch := change{put: fin, values: pf.values, action: action, field: field,
			lockPass: pf.lockPass, newLockPass: pf.newLockPass,
			lockOld: cur.Lock != nil && vault.TouchesLock(cur, fin, pf.values), lockNew: cur.Lock == nil && hasLocked}
		ch.derive = ch.lockOld || ch.lockNew
		if ch.lockOld {
			for _, f := range cur.Fields {
				if f.Level == vault.LevelLocked {
					ch.oldLocked = append(ch.oldLocked, f.Name)
				}
			}
		}
		if cur.ID == "" {
			ch.item, ch.reason = fin.Name, fmt.Sprintf("add %s item (policy %s)", fin.Type, policyText(fin.Policy))
			ch.summary = fmt.Sprintf("added: type %s, policy %s", fin.Type, policyText(fin.Policy))
			return ch, nil
		}
		short, full := describe(cur, fin, pf.values)
		ch.item = cur.Name
		if fin.Name != cur.Name {
			ch.item += ", rename to " + fin.Name
		}
		ch.reason, ch.id, ch.version, ch.summary = "update: "+short, cur.ID, cur.Version, full
		return ch, nil
	case opLockSet, opLockChange, opLockRemove:
		return s.planLockOp(v, q)
	case opAppUnlock:
		return planAppUnlock(v, a)
	case "delete":
		cur, err := getUser(v, a["name"])
		if err != nil {
			return change{}, err
		}
		// Ruling FR-3: an item with an item lock is deleted with presence
		// only, like any other (a forgotten lock password must not make it
		// undeletable); its locked fields are lost with it, so the prompt
		// says so.
		reason := fmt.Sprintf("delete %s item", cur.Type)
		if cur.Lock != nil {
			reason = fmt.Sprintf("DELETE %s item with item lock", cur.Type)
		}
		return change{item: cur.Name, reason: reason, id: cur.ID, version: cur.Version}, nil
	case "backup":
		// Never into the data directory: a backup written over the
		// counter files, audit.log or pending-enroll files would break the
		// vault.
		if s.insideDataDir(a["out"]) {
			return change{}, ErrBadRequest
		}
		return change{item: a["out"], reason: "write backup to"}, nil
	case "passwd":
		return change{item: "vault", reason: "SET NEW vault passphrase"}, nil
	case "rotate-recovery":
		// The new key leaves the agent for the requester (B-02).
		return change{item: "vault", reason: "show NEW recovery key (old key stops working)"}, nil
	case "device-pin":
		if s.EnrollPIN == nil {
			return change{}, errors.New("this machine has no presence PIN (it needs Linux with a TPM)")
		}
		return change{item: "vault", reason: "set the presence PIN"}, nil
	case "device-upgrade":
		slotMove, ctrMove := s.upgrades(v)
		switch {
		case slotMove && ctrMove != "":
			return change{item: "vault", reason: "move the vault to the " + s.Backend.Name() + " device key and the " +
				ctrMove + " rollback counter"}, nil
		case slotMove:
			return change{item: "vault", reason: "move the vault to the " + s.Backend.Name() + " device key"}, nil
		case ctrMove != "":
			return change{item: "vault", reason: "move the vault to the " + ctrMove + " rollback counter"}, nil
		case s.Backend.Strength() != hw.StrengthHardware:
			return change{}, errors.New("no hardware device backend is available on this machine (see `coffer status`)")
		}
		return change{}, fmt.Errorf("the vault already uses the %s backend and the %s rollback counter", s.Backend.Name(),
			hw.CounterKindName(hw.CounterKind(s.Counter)))
	case "rekey":
		return change{item: "vault", reason: "rekey vault"}, nil
	case "enroll-approve":
		_, fp, err := transfer.DecodeCode(a["code"]) // validated by validArgs
		if err != nil {
			return change{}, ErrBadRequest
		}
		// Never inside the data directory (vault, audit log, counters,
		// pending files): the transfer file is meant to leave the machine.
		out := a["out"]
		if s.insideDataDir(out) {
			return change{}, ErrBadRequest
		}
		return change{item: "and write the transfer file " + out, reason: "APPROVE device " + fp + " (must match new machine)",
			fingerprint: fp}, nil
	}
	return change{}, ErrBadRequest
}

// checkKept judges, before the prompt, a field of the final item that
// keeps the value of its source field in cur (From, else its own name)
// under a new kind or file name. It never decrypts anything (scan ruling:
// no validation oracle before presence): a plain kept value (shown by
// `show` anyway) is checked against the new kind; a secret or locked one
// only by kinds, refused if the new kind does not accept every value of
// the old one (kindAccepts), else left to PreparePut after the prompt
// (and, for a locked one, the lock password).
func checkKept(cur vault.Item, f vault.Field) error {
	src := f.From
	if src == "" {
		src = f.Name
	}
	of, ok := cur.Field(src)
	if !ok {
		return nil // Put reports a field without a value
	}
	fileName := f.FileName
	if f.Kind == vault.KindFile && fileName == "" && of.Kind == vault.KindFile {
		fileName = of.FileName
	}
	if of.Kind == f.Kind && fileName == of.FileName {
		return nil // kept as it is
	}
	switch of.Level {
	case vault.LevelPlain:
		return vault.ValidateValue(f.Kind, of.Value, fileName)
	case vault.LevelSecret, vault.LevelLocked:
		if !kindAccepts(f.Kind, of.Kind) {
			return fmt.Errorf("a %s value cannot be kept as %s", of.Kind, f.Kind)
		}
		if f.Kind == vault.KindFile && fileName == "" {
			return errors.New("a file field needs a file name")
		}
		return nil
	}
	return fmt.Errorf("unknown level %q", of.Level)
}

// singleLineKinds are the kinds whose values ValidateValue keeps to one
// line (no \r or \n) and within MaxFieldValue: KindText accepts them all.
var singleLineKinds = []vault.FieldKind{vault.KindText, vault.KindURL, vault.KindTOTP,
	vault.KindCardNumber, vault.KindExpiry, vault.KindPIN, vault.KindDate}

// kindAccepts reports whether every value valid for kind from is valid for
// kind to, judged from ValidateValue's rules (conservative: false when
// unsure). Same kind: yes. KindPassword and KindMultiline accept any value
// up to MaxFieldValue (every kind but file); KindText accepts the
// single-line kinds; nothing else accepts another kind.
func kindAccepts(to, from vault.FieldKind) bool {
	switch {
	case to == from:
		return true
	case from == vault.KindFile:
		return false // up to MaxFileValue, and bytes of any kind
	case to == vault.KindPassword || to == vault.KindMultiline:
		return true
	case to == vault.KindText:
		return slices.Contains(singleLineKinds, from)
	}
	return false
}

// checkPut refuses, before the prompt, what the put of fin (cur: the
// current item, zero for a new one) with pf's values and lock passwords
// would fail on after it (rulings c5/c7), without opening any secret or
// deriving anything (scan ruling: no validation oracle before presence):
// every value must name a field of the final list and pass its kind
// (ErrBadRequest); a change touching the item's lock needs its password
// and no backoff (lockGateLocked); kept values are judged by checkKept;
// and vault.CheckPut runs every other secret-free check (field list,
// policy, names, sizes, a new lock's password). Errors never carry a value
// or a password. s.mu held.
func (s *Server) checkPut(v *vault.Vault, cur, fin vault.Item, pf putFields) error {
	values := pf.values
	if len(fin.Fields) > vault.MaxFields {
		return fmt.Errorf("an item has at most %d fields", vault.MaxFields)
	}
	for n, val := range values {
		f, ok := fin.Field(n)
		if !ok {
			return badRequest("a value was given for %q, which is not a field of the item", n)
		}
		if f.Kind == vault.KindFile && len(val) > vault.MaxFileValue {
			return badRequest("field %q: a file is at most %d bytes (this one is %d)", n, vault.MaxFileValue, len(val))
		}
		fileName := f.FileName
		if of, ok := cur.Field(fieldSource(f)); ok && fileName == "" && of.Kind == vault.KindFile {
			fileName = of.FileName // a kept file keeps its name
		}
		if err := vault.ValidateValue(f.Kind, val, fileName); err != nil {
			return badRequest("field %q: %v", n, err)
		}
	}
	if cur.Lock != nil && vault.TouchesLock(cur, fin, values) {
		if pf.lockPass == nil {
			return ErrLockPasswordRequired
		}
		if err := s.lockGateLocked(cur.ID); err != nil {
			return err
		}
	}
	for _, f := range fin.Fields {
		if _, ok := values[f.Name]; ok {
			continue
		}
		if err := checkKept(cur, f); err != nil {
			return fmt.Errorf("field %q: %w", f.Name, err)
		}
	}
	if fin.Policy.Mode == vault.PolicyGrace && (fin.Policy.GraceMinutes < 1 || fin.Policy.GraceMinutes > maxGraceMinutes) {
		return ErrBadRequest
	}
	// Refuse before prompting what Put would refuse after the prompt
	// (e.g. a grace ssh key changed to type password).
	if err := vault.CheckPolicyType(fin.Policy, fin.Type); err != nil {
		return err
	}
	// A name equal to another item's name, or to another item's id
	// (lookups match ids first, so it would shadow that item), is taken
	// (B-06).
	if other, err := v.Get(fin.Name); err == nil && other.ID != cur.ID {
		return vault.ErrExists
	}
	return v.CheckPut(fin, values, pf.lockPass, pf.newLockPass, s.lockKDF())
}

// fieldSource is the name of the field of the current item whose value f
// keeps when the put gives it none.
func fieldSource(f vault.Field) string {
	if f.From != "" {
		return f.From
	}
	return f.Name
}

// putAction is the audit Action of a put of fin over cur (zero for a new
// item) and its Field: type-change if the type changed, else
// field-protection-change if a field's level changed (Field: that field,
// when exactly one did), else put.
func putAction(cur, fin vault.Item) (action, field string) {
	if cur.ID == "" {
		return audit.ActionPut, ""
	}
	if cur.Type != fin.Type {
		return audit.ActionTypeChange, ""
	}
	var changed []string
	for _, f := range fin.Fields {
		if of, ok := cur.Field(fieldSource(f)); ok && of.Level != f.Level {
			changed = append(changed, f.Name)
		}
	}
	switch len(changed) {
	case 0:
		return audit.ActionPut, ""
	case 1:
		return audit.ActionFieldProtectionChange, changed[0]
	}
	return audit.ActionFieldProtectionChange, ""
}

// mergeItem applies put arguments to cur (zero for a new item): a new
// name, type (v1 names accepted), tags, policy, and the field list (nil:
// cur's list, kept as it is).
func mergeItem(cur vault.Item, a map[string]string, list []vault.Field) (vault.Item, error) {
	it := cur
	it.Tags = slices.Clone(cur.Tags)
	if a["name"] != "" {
		it.Name = a["name"]
	}
	if a["type"] != "" {
		t, ok := vault.LegacyType(a["type"])
		if !ok {
			return vault.Item{}, badRequest("unknown item type %q", a["type"])
		}
		it.Type = t
	}
	if t, ok := a["tags"]; ok {
		it.Tags = nil
		for _, tag := range strings.Split(t, ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				it.Tags = append(it.Tags, tag)
			}
		}
	}
	if it.Policy.Mode == "" {
		it.Policy.Mode = vault.PolicyConfirm
	}
	if a["policy"] != "" {
		it.Policy = vault.Policy{Mode: a["policy"]}
	}
	if g := a["grace-minutes"]; g != "" {
		it.Policy.GraceMinutes, _ = strconv.Atoi(g) // validated by validArgs
	}
	if it.Policy.Mode != vault.PolicyGrace {
		it.Policy.GraceMinutes = 0
	}
	if list != nil {
		it.Fields = list
	} else {
		it.Fields = make([]vault.Field, len(cur.Fields))
		for i, f := range cur.Fields {
			it.Fields[i] = vault.Field{Name: f.Name, Kind: f.Kind, Level: f.Level, FileName: f.FileName}
		}
	}
	return it, nil
}

func policyText(p vault.Policy) string {
	if p.Mode == vault.PolicyGrace {
		return fmt.Sprintf("grace %dm", p.GraceMinutes)
	}
	return vault.PolicyConfirm
}

// describe lists what an update changes: short, for the prompt's Reason
// (fixed words, security-relevant first: a new secret value, lowered
// protection, the policy, the type; the new name is shown in the item
// text), and full, for the audit entry (with old values of the policy and
// type, the fields whose protection changed, and the new name). Never a
// value.
func describe(cur, fin vault.Item, values map[string][]byte) (short, full string) {
	var sh, fu []string
	add := func(s, f string) { sh, fu = append(sh, s), append(fu, f) }
	newSecret, plainValues := false, false
	for n := range values {
		if f, _ := fin.Field(n); f.Level != vault.LevelPlain {
			newSecret = true
		} else {
			plainValues = true
		}
	}
	if newSecret {
		add("REPLACE SECRET", "REPLACE SECRET")
	}
	var lowered, raised []string
	for _, f := range fin.Fields {
		of, ok := cur.Field(fieldSource(f))
		switch {
		case !ok:
		case f.Level.Rank() < of.Level.Rank():
			lowered = append(lowered, f.Name)
		case f.Level.Rank() > of.Level.Rank():
			raised = append(raised, f.Name)
		}
	}
	if len(lowered) > 0 {
		add("LOWER protection", "protection lowered: "+strings.Join(lowered, ", "))
	}
	if pc, pf := policyText(cur.Policy), policyText(fin.Policy); pc != pf {
		add("policy→"+pf, fmt.Sprintf("policy %s→%s", pc, pf))
	}
	if fin.Type != cur.Type {
		add("type→"+string(fin.Type), fmt.Sprintf("type %s→%s", cur.Type, fin.Type))
	}
	if len(raised) > 0 {
		add("protection", "protection raised: "+strings.Join(raised, ", "))
	}
	if plainValues || !sameFieldList(cur.Fields, fin.Fields) {
		add("fields", "fields changed")
	}
	if !slices.Equal(cur.Tags, fin.Tags) {
		add("tags", "tags changed")
	}
	if fin.Name != cur.Name {
		add("rename", "rename to "+fin.Name)
	}
	if len(sh) == 0 {
		return "no changes", "no changes"
	}
	return strings.Join(sh, ", "), strings.Join(fu, ", ")
}

// sameFieldList reports whether fin keeps cur's fields (names, kinds,
// file names and order, each keeping its own value); levels aside.
func sameFieldList(cur, fin []vault.Field) bool {
	return slices.EqualFunc(cur, fin, func(c, f vault.Field) bool {
		return c.Name == f.Name && c.Kind == f.Kind && fieldSource(f) == f.Name &&
			(f.FileName == "" || f.FileName == c.FileName)
	})
}

func (s *Server) mutate(ctx context.Context, r policy.Requester, q *Request) (resp Response) {
	if err := q.withSecret(func() error { return validArgs(q) }); err != nil {
		return fail(err)
	}
	if q.Op == "device-pin" {
		s.pinMu.Lock() // one PIN enrollment at a time
		defer s.pinMu.Unlock()
	}
	s.lockMu()
	s.expireIdleLocked()
	if s.v == nil {
		s.deniedLocked(r, q)
		s.mu.Unlock()
		return fail(ErrLocked)
	}
	var ch change
	defer func() { s.itemsChanged(q.Op, ch.id, resp) }() // runs after s.mu is released
	err := q.withSecret(func() error {
		var err error
		ch, err = s.plan(s.v, q)
		return err
	})
	ch.dropSecrets() // they aliased withSecret's copy, zeroed now
	if err != nil && q.box != nil && q.box.isWiped() {
		s.mu.Unlock() // a lock wiped the secret: nothing was planned
		return fail(ErrLocked)
	}
	if err != nil {
		// Refused before any prompt: on record, rate-limited and unkeyed
		// like other refusals a requester can trigger at will (B-08).
		decision := "refused"
		switch {
		case errors.Is(err, ErrLockedOut):
			decision = lockDecision(err) // lock-backoff, lock-blocked
		case lockPasswordMissing(err):
			decision = decisionLockPasswordRequired // as releases record it (FR-4)
		}
		s.refusedUnpromptedItem(r, decision, q.Op, q.Args["name"], ch.id, ch.field, ch.auditAction(q.Op), err)
		s.mu.Unlock()
		return fail(err)
	}
	v, epoch, closes := s.v, s.epoch, s.closes.Load()
	s.touchLocked()
	s.mu.Unlock()

	perr := s.Presence.Confirm(s.presenceCtx(ctx, v), hw.SanitizePrompt(hw.Prompt{
		Item: ch.item, Requester: hw.RequesterText(displayExe(r), r.Chain, hw.PromptRequesterMax), Reason: ch.reason}, policy.Clean))
	var pc *vault.PassphraseChange
	var dc *vault.DeviceChange
	var pcErr error
	pcErr, pc, dc = s.checkSecret(q, v, perr)
	defer pc.Discard() // after s.mu is released; a no-op once applied
	defer dc.Discard()
	// The prepared KEKs are reachable by a lock without s.mu from here
	// until Discard (I-3a); a lock since the prompt began is seen by the
	// closes check (every lock bumps closes before it wipes).
	kp := s.wipe.parkFuncs(pc.WipeKEK, dc.WipeKEK)
	defer s.wipe.unpark(kp)
	if s.closes.Load() != closes {
		pc.WipeKEK()
		dc.WipeKEK()
	}

	s.lockMu()
	defer s.mu.Unlock()
	refuse := func(decision string, err error) Response {
		e := event(audit.KindDenied, &r)
		e.Item, e.ItemID, e.Decision, e.Method = ch.auditItem(), ch.id, decision, q.Op
		e.Action, e.Field = ch.auditAction(q.Op), ch.field
		s.auditBestEffort(e)
		return fail(err)
	}
	var le *hw.LockoutError
	if s.v == nil || s.epoch != epoch {
		return refuse("locked", ErrLocked) // vault locked during the prompt
	}
	if errors.As(perr, &le) {
		return refuse("lockout", perr)
	}
	if errors.Is(perr, hw.ErrUnavailable) {
		if ctx.Err() == nil {
			presenceUnavailable(perr)
		}
		return refuse("unavailable", ErrPresenceUnavailable)
	}
	if perr != nil {
		return refuse("denied", ErrDenied)
	}
	if ch.id != "" {
		if cur, err := s.v.Get(ch.id); err != nil || cur.ID != ch.id || cur.Version != ch.version {
			return refuse("conflict", ErrConflict)
		}
	}
	if ch.derive {
		return s.mutateLocked(&r, q, ch, s.v, epoch, refuse)
	}
	switch {
	case errors.As(pcErr, &le):
		return refuse("lockout", pcErr)
	case errors.Is(pcErr, hw.ErrDenied): // the backend's own prompt was declined
		return refuse("denied", ErrDenied)
	case errors.Is(pcErr, vault.ErrWrongPassphrase):
		return refuse("wrong-passphrase", ErrWrongPassphrase)
	case q.Op == "device-upgrade" && errors.Is(pcErr, hw.ErrUnavailable):
		// Not a presence problem: the new backend cannot make a key
		// (e.g. an unsigned macOS build, Windows Hello not set up).
		e := event(audit.KindDenied, &r)
		e.Item, e.Decision, e.Method = ch.item, "unavailable", q.Op
		s.auditBestEffort(e)
		return Response{Err: "the " + s.Backend.Name() + " device key could not be created: " + pcErr.Error() +
			"; the vault is unchanged"}
	case errors.Is(pcErr, hw.ErrUnavailable):
		return refuse("unavailable", ErrPresenceUnavailable)
	case pcErr != nil:
		return refuse("error", pcErr) // nothing changed; on record (I3)
	}
	s.touchLocked()
	switch q.Op {
	case "put":
		return s.opPut(s.v, &r, q, ch)
	case "delete":
		return s.opDelete(s.v, &r, ch)
	case "backup":
		return s.opBackup(s.v, &r, q, ch)
	case "enroll-approve":
		return s.opEnrollApprove(s.v, &r, q, ch)
	case "device-upgrade":
		return s.opDeviceUpgrade(s.v, &r, ch, dc)
	case "device-pin":
		return s.opDevicePIN(&r, q, ch, closes)
	case opAppUnlock:
		return s.opSetAppUnlock(s.v, &r, ch)
	}
	if s.beforeKeyOp != nil {
		s.beforeKeyOp(ctx)
	}
	if q.Op == "rotate-recovery" && ctx.Err() != nil {
		// The requester went away after approving (B-10 cancels ctx on
		// disconnect): nothing has changed yet, so do not make a recovery
		// key nobody will receive (V-AB-02).
		return refuse("cancelled", ctx.Err())
	}
	return s.keyOp(ctx, s.v, &r, q, ch, pc)
}

// opDevicePIN enrolls the presence PIN (outside the vault; s.mu held, the
// vault state re-checked) and records device-pin whenever the PIN object
// may have been replaced: also when the enrollment reports an error after
// writing it, or the audit append fails.
func (s *Server) opDevicePIN(r *policy.Requester, q *Request, ch change, closes uint64) Response {
	// Only the PIN is cloned out of a step of the request's secret (the
	// step's copy, the passphrase too, is zeroed as it ends), so no copy
	// of the passphrase crosses the enrollment's TPM call and file write;
	// the clone cannot be torn by a lock, and EnrollPIN consumes it. A
	// lock since the operation began (closes moved: every lock bumps it
	// before it wipes; s.v wiped; the request's secret wiped) stops here,
	// before the PIN object is touched.
	var pin []byte
	err := q.withSecret(func() error {
		_, p, _ := decodePair(q.Secret)
		pin = bytes.Clone(p)
		return nil
	})
	defer secmem.Wipe(pin)
	var enrollErr error
	if err == nil {
		if s.beforePINEnroll != nil {
			s.beforePINEnroll()
		}
		switch {
		case s.closes.Load() != closes || s.v == nil || s.v.Wiped() || q.box != nil && q.box.isWiped():
			err = ErrLocked
		case allZero(pin):
			err = ErrBadRequest
		default:
			enrollErr = s.EnrollPIN(pin)
		}
	}
	if err != nil {
		return fail(err) // the PIN object was not touched
	}
	e := event(audit.KindDevicePIN, r)
	e.Item = ch.item
	if enrollErr != nil {
		e.Decision = "error" // the PIN may or may not have been replaced
	}
	auditErr := s.appendKeyed(e)
	switch {
	case enrollErr != nil:
		return fail(fmt.Errorf("enroll the presence PIN: %w", enrollErr))
	case auditErr != nil:
		return okData(map[string]string{"audit_error": auditErr.Error()})
	}
	return Response{OK: true}
}

func (s *Server) opPut(v *vault.Vault, r *policy.Requester, q *Request, ch change) Response {
	it := ch.put
	// Seal the values (CPU, s.mu held: no Save of s.v can hold v.mu) on a
	// private copy, zeroed as the step ends; the change is applied in
	// memory after it, and the file is saved later (appendKeyed →
	// saveVault), so no copy of the request's secret is held across file
	// I/O, out of a lock's reach.
	c, err := v.PreparePutFrom(it, q.lockSource(), vault.DefaultLockKDF())
	defer c.Discard()
	if errors.Is(err, ErrLocked) {
		return fail(ErrLocked) // a lock wiped the values: nothing changed
	}
	if err == nil {
		err = v.ApplyChange(c)
	}
	if err != nil {
		return s.failApproved(r, "put", ch, err) // changes nothing on error
	}
	// Resolve the saved item by id (an update) or by exact name (a new
	// item), never through Get's id-first lookup (B-06).
	saved, err := savedItem(v, ch.id, it.Name)
	if err != nil {
		s.discardLocked("put", r)
		return fail(err)
	}
	s.gate.Revoke(saved.ID) // policy or secret may have changed
	e := event(audit.KindPut, r)
	e.Item, e.ItemID, e.Method = saved.Name, saved.ID, ch.summary
	e.Action, e.Field = ch.action, ch.field
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked("put", r)
		return fail(err)
	}
	return okData(metaOf(saved))
}

// savedItem returns the item with id, or (id "") the item named name.
func savedItem(v *vault.Vault, id, name string) (vault.Item, error) {
	if id != "" {
		it, err := v.Get(id)
		if err == nil && it.ID != id {
			err = vault.ErrNotFound
		}
		return it, err
	}
	for _, it := range v.Items() {
		if it.Name == name {
			return it, nil
		}
	}
	return vault.Item{}, vault.ErrNotFound
}

func (s *Server) opDelete(v *vault.Vault, r *policy.Requester, ch change) Response {
	if err := v.Delete(ch.id); err != nil {
		return s.failApproved(r, "delete", ch, err)
	}
	s.gate.Revoke(ch.id)
	e := event(audit.KindDelete, r)
	e.Item, e.ItemID, e.Action = ch.item, ch.id, audit.ActionDelete
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked("delete", r)
		return fail(err)
	}
	return Response{OK: true}
}

// opBackup: out must be absolute (the agent's working directory is not the
// client's). Save first: backup.Write refuses unsaved changes; the audit
// append comes after the write (it would dirty the vault again).
func (s *Server) opBackup(v *vault.Vault, r *policy.Requester, q *Request, ch change) Response {
	out := q.Args["out"]
	if err := saveVault(v); err != nil {
		return s.failApproved(r, "backup", ch, err)
	}
	if err := backup.Write(v, out); err != nil {
		return s.failApproved(r, "backup", ch, err)
	}
	e := event(audit.KindBackup, r)
	e.Item = out
	if err := s.appendKeyed(e); err != nil {
		return fail(err)
	}
	return Response{OK: true}
}

// keyOp runs passwd / rotate-recovery / rekey (confirmed, s.mu held).
//
// passwd applies pc, prepared by mutate without s.mu (KDF and device
// backend call); the lock epoch was re-checked since. ctx is the
// request's: it ends when the requester goes away.
func (s *Server) keyOp(ctx context.Context, v *vault.Vault, r *policy.Requester, q *Request, ch change, pc *vault.PassphraseChange) Response {
	switch q.Op {
	case "passwd":
		if err := v.ApplyPassphrase(pc); err != nil {
			// Nothing changed; on record like every refused passwd (I3).
			e := event(audit.KindDenied, r)
			e.Decision, e.Method = "error", q.Op+": "+hw.CleanText(err.Error())
			if errors.Is(err, vault.ErrSlotChanged) {
				e.Decision, err = "conflict", ErrConflict
			}
			s.auditBestEffort(e)
			return fail(err)
		}
		if err := saveVault(v); err != nil {
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		e := event(audit.KindPasswd, r)
		e.Method = "current passphrase verified; new passphrase set by the requester"
		return s.doneAfterSave(e)

	case "rotate-recovery":
		rk, err := v.RotateRecovery()
		if err != nil {
			return s.failApproved(r, q.Op, ch, err) // nothing changed
		}
		defer rk.Wipe()
		// The new key is wiped by a lock like every other secret (ruling
		// r4c), even while the Save or the audit write below is stuck. A
		// lock that wiped the vault before this registration is seen by
		// the Wiped check (wipe.all wipes vaults and parked secrets in one
		// section).
		kp := s.wipe.parkFuncs(rk.Wipe)
		if v.Wiped() {
			rk.Wipe()
		}
		if err := saveVault(v); err != nil {
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		if s.afterRotateSave != nil {
			s.afterRotateSave(ctx)
		}
		// The new key is in effect on disk now. The audit entry says
		// whether it can still reach the requester (V-AB-02): the
		// connection's ctx ends when the requester goes away (B-10).
		delivery := "new recovery key released to the requester"
		if ctx.Err() != nil {
			delivery = "key not delivered (requester gone)"
		}
		if s.wipe.isWiped(kp) {
			delivery = "key not delivered (wiped by a lock before it was shown; rotate again)"
		}
		// RotateRecovery also rekeyed (A-01): hand the audit log over to
		// the new log key exactly as rekey does. Return the key even if
		// this or the audit record fails (withholding it would lose the
		// key; Seal completes a missing hand-off at the next unlock).
		var resp Response
		if err := s.rotateLogKey(v); err != nil {
			// No keyed append before the hand-off entry is anchored: lock
			// the vault (nothing unsaved is lost: the rotation is saved)
			// and record the rotation, which stands, unkeyed with the
			// hand-off error. This close is the operation's own, not a lock:
			// it spares the key, which stays registered, so a real lock
			// meanwhile still wipes it.
			s.closeVaultKeeping(kp)
			e := event(audit.KindRotateRecovery, r)
			e.Method = "rotated; new recovery key in effect; " + delivery +
				"; audit log hand-off failed (completed at the next unlock), vault locked: " + hw.CleanText(err.Error())
			s.appendLocked(e)
			resp = okData(map[string]string{"audit_error": err.Error()})
		} else {
			e := event(audit.KindRotateRecovery, r)
			e.Method = delivery
			if ctx.Err() != nil {
				e.Method = "rotated; " + delivery
			}
			resp = s.doneAfterSave(e)
		}
		if !s.wipe.unpark(kp) {
			if !strings.Contains(delivery, "wiped by a lock") {
				// Wiped during the audit write above: record it too.
				e := event(audit.KindRotateRecovery, r)
				e.Method = "rotated; key not delivered (wiped by a lock before it was shown; rotate again)"
				s.appendLocked(e)
			}
			secmem.Wipe(resp.Secret)
			return fail(errRecoveryNotDelivered)
		}
		resp.Secret = []byte(rk.String())
		return resp

	case "rekey":
		// Order (Task 7): Rekey -> Save (keys [..,old,new], head unchanged)
		// -> RotateKey(old,new) -> SetLogHead -> Save; no Append in between.
		if err := v.Rekey(); err != nil {
			return s.failApproved(r, q.Op, ch, err) // nothing changed
		}
		if err := saveVault(v); err != nil {
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		if err := s.rotateLogKey(v); err != nil {
			// Disk holds a recoverable state (Seal completes the rotation
			// at next unlock); in memory we must not append under the new
			// key before the hand-off entry is anchored.
			s.discardLocked(q.Op, r)
			return fail(err)
		}
		return s.doneAfterSave(event(audit.KindRekey, r))
	}
	return fail(ErrBadRequest)
}

// rotateLogKey hands the audit log over to the log key a Rekey or
// RotateRecovery installed, once the vault holding it is saved:
// RotateKey(old, new) -> SetLogHead -> Save, with no Append in between. On
// error the caller discards the vault (no append under the new key before
// the hand-off entry is anchored).
func (s *Server) rotateLogKey(v *vault.Vault) error {
	if s.logHandoverErr != nil {
		if err := s.logHandoverErr(); err != nil {
			return err
		}
	}
	// The hand-off entry is MAC'd and both key copies wiped before the
	// write (a lock during it wipes the vault: wipe.go).
	oldK, newK := v.PrevLogKey(), v.LogKey()
	p, err := s.log.PrepareRotateKey(oldK, newK)
	secmem.Wipe(oldK)
	secmem.Wipe(newK)
	var seq uint64
	var mac []byte
	if err == nil {
		seq, mac, err = s.log.Commit(p)
	}
	if err == nil {
		err = v.SetLogHead(seq, mac)
	}
	if err == nil {
		err = saveVault(v)
	}
	return err
}

// upgrades reports what `coffer device upgrade` would move (v's own lock
// suffices: s.Backend is fixed):
// the device slot (a hardware backend the slot does not use yet) and the
// rollback counter (the kind CounterUpgrade names, or "").
func (s *Server) upgrades(v *vault.Vault) (slotMove bool, ctrMove string) {
	slotMove = s.Backend.Strength() == hw.StrengthHardware &&
		!strings.HasPrefix(v.Protection(), s.Backend.Name()+" backend,")
	return slotMove, v.CounterUpgrade()
}

// opDeviceUpgrade applies dc (if the slot moves), prepared by mutate
// without s.mu (passphrase check, new device key), and the explicit
// rollback-counter rebase (if the machine counter succeeds the vault's),
// saves (structural; the counter is set up by this save if needed, and the
// old device key deleted after it) and audits the move from → to.
func (s *Server) opDeviceUpgrade(v *vault.Vault, r *policy.Requester, ch change, dc *vault.DeviceChange) Response {
	slotMove, ctrMove := s.upgrades(v)
	if slotMove != (dc != nil) {
		return s.failApproved(r, "device-upgrade", ch, ErrConflict) // changed since the confirmation
	}
	from := v.Protection()
	if dc != nil {
		if err := v.ApplyDevice(dc); err != nil {
			if errors.Is(err, vault.ErrSlotChanged) {
				err = ErrConflict
			}
			return s.failApproved(r, "device-upgrade", ch, err) // nothing changed
		}
	}
	if ctrMove != "" {
		if err := v.RebaseCounter(); err != nil {
			s.discardLocked("device-upgrade", r)
			return fail(err)
		}
	}
	gen := v.Generation()
	if err := saveVault(v); err != nil {
		if v.Generation() == gen {
			// Nothing reached disk (the file still opens as before: a counter
			// is only set up once the move is recorded in it): drop the
			// change unsaved.
			s.discardLocked("device-upgrade", r)
			return fail(err)
		}
		if !v.RebasePending() {
			// The file was written under the new counter; only its
			// increment failed, which the next save or open catches up.
			e := event(audit.KindDeviceUpgrade, r)
			e.Item, e.Method = ch.item, "from "+from+" to "+v.Protection()+"; rollback counter "+v.CounterRebased()+
				"; WARNING: the counter increment failed ("+err.Error()+"), caught up at the next save or unlock"
			return s.doneAfterSave(e)
		}
		// The counter move was recorded in the file (with the new device
		// slot, if it moved) but not completed. That file opens as it is
		// (vault.Save, final-review I2), so the vault stays unlocked, on the
		// earlier counter, and `coffer device upgrade` can be run again.
		v.AbortRebase()
		e := event(audit.KindDeviceUpgrade, r)
		e.Item, e.Decision = ch.item, "incomplete"
		e.Method = "from " + from + " to " + v.Protection() + "; rollback counter move to " + ctrMove +
			" not completed: " + err.Error()
		s.auditBestEffort(e)
		msg := "the move to the " + ctrMove + " rollback counter did not complete (" + err.Error() + "); the vault " +
			"is unchanged otherwise and still opens; run `coffer device upgrade` again"
		if dc != nil {
			msg = "the vault was moved to the " + s.Backend.Name() + " device key, but " + msg
		}
		return Response{Err: msg}
	}
	e := event(audit.KindDeviceUpgrade, r)
	e.Item, e.Method = ch.item, "from "+from+" to "+v.Protection()
	if rb := v.CounterRebased(); rb != "" {
		e.Method += "; rollback counter " + rb
		if err := v.RetireError(); err != nil {
			e.Method += "; WARNING: the soft counter was not retired yet (retried at every save): " + err.Error()
		}
	}
	return s.doneAfterSave(e)
}

// failApproved records (keyed while unlocked) a change that was approved
// but failed without changing anything, with decision "error" (or
// "conflict") and the cleaned error text, and returns the error (B-08).
func (s *Server) failApproved(r *policy.Requester, op string, ch change, err error) Response {
	e := event(audit.KindDenied, r)
	e.Item, e.ItemID, e.Decision, e.Method = ch.auditItem(), ch.id, "error", op+": "+hw.CleanText(err.Error())
	e.Action, e.Field = ch.auditAction(op), ch.field
	if errors.Is(err, ErrConflict) {
		e.Decision = "conflict"
	}
	s.auditBestEffort(e)
	return fail(err)
}

// refusedUnprompted records a request refused before any prompt (an
// unknown item, a plan-stage refusal): rate-limited and unkeyed (see
// refusalWindow), as a requester can trigger it at will; s.mu held.
func (s *Server) refusedUnprompted(r policy.Requester, decision, op, item string, err error) {
	s.refusedUnpromptedField(r, decision, op, item, "", "", err)
}

// refusedUnpromptedField is refusedUnprompted with the audit Field and
// Action of the refused request.
func (s *Server) refusedUnpromptedField(r policy.Requester, decision, op, item, field, action string, err error) {
	s.refusedUnpromptedItem(r, decision, op, item, "", field, action, err)
}

// refusedUnpromptedItem is refusedUnpromptedField with the refused item's
// id ("" when not resolved).
func (s *Server) refusedUnpromptedItem(r policy.Requester, decision, op, item, itemID, field, action string, err error) {
	write, suppressed := s.limitRefusal(refusalKey{displayExe(r), decision + " " + op}, item)
	if !write {
		return
	}
	e := event(audit.KindDenied, &r)
	e.Item, e.ItemID, e.Decision, e.Method = item, itemID, decision, op
	e.Field, e.Action = field, action
	if err != nil {
		e.Method += ": " + hw.CleanText(err.Error())
	}
	if suppressed > 0 {
		e.Method += fmt.Sprintf(" (+%d similar suppressed)", suppressed)
	}
	s.appendRefusal(e)
}

// auditAction is the audit Action of a refusal of ch: the action the
// change would have been recorded with (a put's type-change etc.), else
// opAction.
func (ch change) auditAction(op string) string {
	if ch.action != "" {
		return ch.action
	}
	return opAction(op)
}

// opAction is the audit Action of a refused item mutation ("" for other
// ops).
func opAction(op string) string {
	switch op {
	case "put":
		return audit.ActionPut
	case "delete":
		return audit.ActionDelete
	case opLockSet:
		return audit.ActionLockSet
	case opLockChange:
		return audit.ActionLockChange
	case opLockRemove:
		return audit.ActionLockRemove
	case opAppUnlock:
		return audit.ActionAppUnlockOn
	}
	return ""
}

// doneAfterSave records e for a change already saved to disk. The change
// stands either way, so an audit failure is reported in Data, not as Err.
func (s *Server) doneAfterSave(e audit.Event) Response {
	if err := s.appendKeyed(e); err != nil {
		return okData(map[string]string{"audit_error": err.Error()})
	}
	return Response{OK: true}
}

// opEnrollApprove (confirmed, s.mu held): add the transfer slot, save and
// audit it (appendKeyed saves), then write the transfer file to out: an
// export with only the recovery and transfer slots (no device slot, so the
// file cannot be attacked through this machine's passphrase-only device
// slot), written after the audit save so it carries the newest log head.
// If the save fails the vault is locked unsaved, so the slot never reaches
// disk.
func (s *Server) opEnrollApprove(v *vault.Vault, r *policy.Requester, q *Request, ch change) Response {
	at := time.Now()
	fp, err := transfer.Approve(v, q.Args["code"], at)
	if err != nil {
		return s.failApproved(r, q.Op, ch, err) // nothing changed
	}
	e := event(audit.KindEnrollApprove, r)
	e.Item, e.Method = "new device "+fp, "enroll-approve"
	if err := s.appendKeyed(e); err != nil {
		s.discardLocked(q.Op, r)
		return fail(err)
	}
	info := EnrollInfo{Fingerprint: fp, VaultFP: transfer.VaultFingerprint(v.BackupSigningPublic()), Vault: v.Path(), Expires: at.Add(transfer.Lifetime).UTC().Truncate(time.Second)}
	out := q.Args["out"]
	b, err := v.ExportForTransfer()
	if err == nil {
		err = store.WriteAtomic(out, b)
	}
	if err != nil {
		return Response{Err: "agent: the transfer slot was added and saved, but writing the transfer file " + out +
			" failed (" + err.Error() + "); run enroll-approve again with another --out"}
	}
	info.Out = out
	return okData(info)
}

// insideDataDir reports whether p lies in the agent's data directories (the
// vault's and the audit log's), where an output file could overwrite the
// vault, the log, the rollback counter or pending-enrollment files.
func (s *Server) insideDataDir(p string) bool {
	return InsideDir(p, filepath.Dir(s.Vault)) || InsideDir(p, filepath.Dir(s.Log))
}

// InsideDir reports whether path p lies in directory dir (or is dir), by
// cleaned absolute path and by resolved symlinks, case-insensitively (which
// at worst over-refuses on case-sensitive file systems).
func InsideDir(p, dir string) bool {
	under := func(p, dir string) bool {
		ap, err1 := filepath.Abs(p)
		ad, err2 := filepath.Abs(dir)
		if err1 != nil || err2 != nil {
			return true // cannot tell: refuse
		}
		ap, ad = strings.ToLower(filepath.Clean(ap)), strings.ToLower(filepath.Clean(ad))
		return ap == ad || strings.HasPrefix(ap, strings.TrimRight(ad, string(filepath.Separator))+string(filepath.Separator))
	}
	if under(p, dir) {
		return true
	}
	rd, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	rp := p
	if r, err := filepath.EvalSymlinks(filepath.Dir(p)); err == nil {
		rp = filepath.Join(r, filepath.Base(p))
	}
	return under(rp, rd)
}

// checkSecret runs an operation's passphrase check (and prepares its new
// passphrase or device key) on q.Secret, a private copy (withSecret).
// s.mu not held (KDF, backend; device-upgrade may prompt).
//
// The passphrases come from the request through sources (passSource): the
// vault takes a private copy for each key derivation only, after it read
// its state (never while waiting for v.mu, which another operation's Save
// may hold across stuck I/O) and never across a device call or prompt
// (N1, ruling r4f). A copy is never torn by a lock, so a device or TPM
// check never gets a zeroed passphrase; a lock before a step stops it
// (ErrLocked, or ErrClosed once the vault is wiped).
func (s *Server) checkSecret(q *Request, v *vault.Vault, perr error) (pcErr error, pc *vault.PassphraseChange,
	dc *vault.DeviceChange) {
	whole := q.passSource(func(q *Request) []byte { return q.Secret })
	cur := q.passSource(func(q *Request) []byte { c, _, _ := decodePair(q.Secret); return c })
	switch {
	case perr == nil && q.Op == "passwd":
		// s.mu not held: check the current passphrase (KDF, backend), then
		// prepare the new one (B-02: the requester must know the current
		// passphrase, as for device-pin and device-upgrade).
		next := q.passSource(func(q *Request) []byte { _, n, _ := decodePair(q.Secret); return n })
		if pcErr = v.VerifyPassphraseFrom(cur); pcErr == nil {
			pc, pcErr = v.PreparePassphraseFrom(next)
		}
	case perr == nil && q.Op == "rotate-recovery":
		pcErr = v.VerifyPassphraseFrom(whole) // s.mu not held (B-02)
	case perr == nil && q.Op == "device-upgrade":
		// s.mu not held; may prompt. A counter-only move still checks the
		// passphrase.
		if slotMove, _ := s.upgrades(v); slotMove {
			dc, pcErr = v.PrepareDeviceFrom(whole, s.Backend)
		} else {
			pcErr = v.VerifyPassphraseFrom(whole)
		}
	case perr == nil && q.Op == "device-pin":
		// s.mu not held: the passphrase check (KDF, backend). The PIN is
		// only enrolled below, under s.mu, after the vault state is
		// re-checked.
		pcErr = v.VerifyPassphraseFrom(cur)
		if s.afterPINVerify != nil {
			s.afterPINVerify()
		}
	}
	return pcErr, pc, dc
}
