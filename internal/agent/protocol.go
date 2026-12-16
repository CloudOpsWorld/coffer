// Package agent implements the coffer agent daemon and its control protocol.
//
// Wire format (v2): one JSON Request per line from the client, answered by
// one JSON Response per line, over the user-only ipc endpoint. Secrets
// travel only in Request.Secret (unlock / passwd / rotate-recovery
// passphrases, put values) and Response.Secret (reveal-field, copy-field,
// rotate-recovery); never in Args, Data or Err. Several secrets in one
// Secret are framed as parts (encodeParts): "value.NAME" for the value of
// field NAME, "lock" and "new-lock" for item lock passwords.
//
// Ops and their Args:
//
//	status                        Data: Status (does not count as activity)
//	ui-events       [after]       Data: UIEvents: the events after seq "after", waiting
//	                              up to 25 s for one (not activity, not audited)
//	ui-capture      excluded      "true"|"false": audits the desktop app's capture
//	                              exclusion change (kind ui-capture); no prompt
//	unlock          Secret=pass   Data: UnlockInfo
//	lock
//	shutdown                      lock, then stop the agent (after answering)
//	types                         Data: []TypeMeta (the type catalogue)
//	list            [type, tag, text]
//	                              Data: []ItemMeta (no secret values, no file bytes)
//	show            name          Data: ItemMeta (no secret values, no file bytes)
//	reveal-field    name, field, purpose; Secret: part lock for a locked field
//	                              Data: FieldInfo, Secret: the field's value
//	                              (field "" = the type's Main field)
//	copy-field      as reveal-field (the client puts the value on the clipboard)
//	totp            name, field; Secret: part lock for a locked field
//	                              Data: TOTPInfo, Secret: the current code (the
//	                              seed never leaves the agent; field "" = the
//	                              first totp field)
//	put             see PutArgs   Data: ItemMeta; Secret: parts value.NAME, and
//	                              lock (a change touching the item lock) or
//	                              new-lock (the item gets its first locked field)
//	item-lock-set   name, fields (comma-joined)
//	                              Secret: part new-lock; lock the named fields
//	item-lock-change name         Secret: parts lock, new-lock
//	item-lock-remove name         Secret: part lock; the locked fields become secret
//	item-app-unlock name, on      "true"|"false": allow (or stop) one-use unlock of the
//	                              item's locked SSH key or git field through the desktop
//	                              app (desktop spec §10); presence; Data: ItemMeta
//	unlock-once     request       Secret: part lock; the verified desktop app answers a
//	                              held unlock-request (UnlockRequest.ID) with the item's
//	                              lock password: the held request uses it once. Refused
//	                              (denied) for any other requester
//	unlock-cancel   request       the verified desktop app ends a held request unanswered
//	delete          name
//	backup          out           (Save, then signed backup to out)
//	audit-verify                  Data: audit.Report
//	audit-show      last          Data: []audit.Event (newest `last`, default 20; unverified)
//	item-history    name, since, limit
//	                              Data: audit.History (name: a name or id, also a
//	                              deleted item's id; since: RFC 3339; limit: default
//	                              100, at most 1000, for verified and for unverified
//	                              events each; from the verified chain, with
//	                              anchored side logs and gap markers; events not
//	                              written under the log key (unkeyed) are flagged
//	                              unverified, sealed or not, after a gap marker;
//	                              no presence, not audited)
//	passwd          Secret=len16(current)|current|new (encodePair)
//	rotate-recovery Secret=current passphrase
//	                              Secret: the new recovery key (display form)
//	rekey
//	device-pin      Secret=len16(pass)|pass|pin (encodePair)
//	                              enroll/change the presence PIN (Linux TPM)
//	device-upgrade  Secret=current passphrase
//	                              move the device slot to the agent's (hardware) backend
//	enroll-approve  code, out     Data: EnrollInfo (transfer slot added and saved;
//	                              out (absolute, required) gets the transfer file: an
//	                              export with only the recovery and transfer slots)
//
// Err is one of the fixed codes below (ErrLocked etc. by their text) or a
// free-form message that never contains secret material.
package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"coffer/internal/secmem"
	"coffer/internal/vault"
)

// Request is one control request.
type Request struct {
	Op     string            `json:"op"`
	Args   map[string]string `json:"args,omitempty"`
	Secret []byte            `json:"secret,omitempty"`
	// box (agent side, not sent) holds Secret while the operation runs,
	// where a lock can wipe it; Secret is then nil outside withSecret
	// (wipe.go).
	box *secretBox
}

// Response is the answer to one Request.
type Response struct {
	OK     bool            `json:"ok"`
	Err    string          `json:"err,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
	Secret []byte          `json:"secret,omitempty"`
}

// Error codes carried in Response.Err; Client methods return these values.
var (
	ErrLocked          = errors.New("locked")
	ErrDenied          = errors.New("denied")
	ErrNotFound        = errors.New("not found")
	ErrExists          = errors.New("exists")
	ErrWrongPassphrase = errors.New("wrong passphrase")
	ErrNotImplemented  = errors.New("not implemented")
	ErrBadRequest      = errors.New("bad request")
	ErrConflict        = errors.New("item changed during confirmation; retry")
	// Team sharing.
	ErrSelfApproval = errors.New("an admin may not approve their own access")
	ErrSameAdmin    = errors.New("the proposer cannot co-sign; a second admin must")
	ErrExpired      = errors.New("expired")  // with a detail
	ErrNoGrant      = errors.New("no grant") // with a detail: none, revoked, used up
	ErrTeam         = errors.New("team")     // with a detail: a refusal by or about the team server
	// ErrPresenceUnavailable: the agent has no way to ask for confirmation
	// (the soft presence prompt needs the agent's own terminal). Distinct
	// from ErrDenied: nobody refused anything.
	ErrPresenceUnavailable = errors.New("presence unavailable")
	// ErrAuditTampered: the audit log failed verification. On the wire it
	// is followed by ": <detail>" (seq and reason; never secret).
	ErrAuditTampered = errors.New("audit log tampered")
	// ErrLockedOut: the hardware refused after too many wrong attempts
	// (TPM dictionary-attack lockout, Windows Hello / presence PIN
	// lockout). On the wire it is followed by ": <detail>" saying how long
	// to wait when that is known.
	ErrLockedOut = errors.New("locked out")
	// ErrDeviceUnavailable: the vault's device backend cannot be used to
	// unlock (not the presence prompt). Followed by ": <detail>".
	ErrDeviceUnavailable = errors.New("device unavailable")
	// ErrLockPasswordRequired: the request needs an item lock password (a
	// locked field, a change that touches an item lock, a new lock) and
	// carried none. No prompt was shown.
	ErrLockPasswordRequired = errors.New("lock password required")
	// ErrWrongLockPassword: the item lock password did not open the lock
	// (after an approved prompt; counted toward the item's backoff).
	ErrWrongLockPassword = errors.New("wrong lock password")
	// ErrItemLocked: a locked field was asked for over a channel that
	// cannot carry a lock password (SSH agent, git). Followed by
	// ": <why>".
	ErrItemLocked = errors.New("item locked")
	// ErrBusy: another whole-log read (item-history, audit-verify) is
	// running; retry when it has ended. Nothing was read or released.
	ErrBusy       = errors.New("busy: another audit log read is running; retry when it has ended")
	ErrLogStalled = errors.New("busy: the audit log is not responding (an earlier write has not completed); " +
		"retry later, or if it persists, check the log's disk and restart the agent (`coffer agent stop`)")
)

// ErrSSHEndpointInUse is returned by Serve when the SSH agent endpoint is
// held by another process (not a wire code).
var ErrSSHEndpointInUse = errors.New("agent: SSH agent endpoint in use")

// codes are the fixed Response.Err values. A code in detailCodes may be
// followed by ": <detail>"; Client methods return an error matching the code
// (errors.Is) that carries the detail. Every other code is matched exactly,
// so a free-form error that happens to start with a code word is not
// mistaken for it.
var codes = []error{ErrLocked, ErrDenied, ErrNotFound, ErrExists, ErrWrongPassphrase, ErrNotImplemented, ErrBadRequest,
	ErrConflict, ErrPresenceUnavailable, ErrAuditTampered, ErrLockedOut, ErrDeviceUnavailable,
	ErrLockPasswordRequired, ErrWrongLockPassword, ErrItemLocked, ErrBusy, ErrLogStalled,
	ErrSelfApproval, ErrSameAdmin}

// detailCodes are the codes that carry ": <detail>" on the wire.
var detailCodes = []error{ErrAuditTampered, ErrLockedOut, ErrDeviceUnavailable, ErrNotFound, ErrBadRequest, ErrItemLocked,
	ErrExpired, ErrNoGrant, ErrTeam}

// Status describes the agent.
// UIEvent is one change the desktop app shows: "locked", "unlocked", or
// "items-changed" with the item IDs. It never carries a name or a value.
//
// unlock-request and unlock-ended (desktop spec §10) carry Unlock and reach
// only connections that pass the app identity check; other pollers skip
// them (their Seq still advances).
type UIEvent struct {
	Seq    uint64         `json:"seq"`
	Kind   string         `json:"kind"`             // "locked" | "unlocked" | "items-changed" | "unlock-request" | "unlock-ended"
	Items  []string       `json:"items,omitempty"`  // item IDs, for items-changed
	Unlock *UnlockRequest `json:"unlock,omitempty"` // unlock-request; unlock-ended carries only its ID
}

// UnlockRequest is a held SSH or git request for an item with app-unlock
// (desktop spec §10.3; ruling P2-10): IDs and display metadata, never a
// secret or a reason text. The app answers with unlock-once or
// unlock-cancel naming ID.
type UnlockRequest struct {
	ID          string   `json:"id"`                     // 32 hex characters
	Item        string   `json:"item,omitempty"`         // item ID
	Field       string   `json:"field,omitempty"`        // the locked field
	Channel     string   `json:"channel,omitempty"`      // "ssh" | "git"
	Chain       []string `json:"chain,omitempty"`        // the requester, then its parents (display names)
	Host        string   `json:"host,omitempty"`         // ssh: the destination host key fingerprint ("" = unbound)
	Forwarded   bool     `json:"forwarded,omitempty"`    // ssh: a forwarded agent connection
	SecondsLeft int      `json:"seconds_left,omitempty"` // until the hold ends
}

// UIEvents answers ui-events.
type UIEvents struct {
	Seq    uint64    `json:"seq"` // the newest seq; pass it as after next time
	Events []UIEvent `json:"events"`
	Missed bool      `json:"missed,omitempty"` // after fell out of the ring: refresh everything
}

type Status struct {
	Unlocked    bool   `json:"unlocked"`
	Vault       string `json:"vault"`
	NoVault     bool   `json:"no_vault,omitempty"` // nothing at Vault yet (`coffer init` makes one)
	Weak        bool   `json:"weak,omitempty"`
	Items       int    `json:"items,omitempty"`
	IdleTimeout string `json:"idle_timeout"`
	PID         int    `json:"pid"`
	SSH         bool   `json:"ssh"`                    // the SSH agent endpoint is being served
	SSHEndpoint string `json:"ssh_endpoint,omitempty"` // its address (SSH_AUTH_SOCK value / pipe)
	SSHOff      string `json:"ssh_off,omitempty"`      // why SSH is off, if it is

	// The agent's hardware selection (Task 11).
	Backend  string   `json:"backend,omitempty"`  // device backend for new device slots, e.g. "windows-hello, hardware"
	Presence string   `json:"presence,omitempty"` // how confirmations are asked
	Counter  string   `json:"counter,omitempty"`  // machine rollback counter, e.g. "dpapi (software)"
	Notes    []string `json:"notes,omitempty"`    // every fallback taken
	// Protection describes the unlocked vault's device slot; Upgrade: it is
	// weak and the backend is hardware (`coffer device upgrade` applies).
	// CounterUpgrade: the machine counter the vault can move to.
	Protection     string `json:"protection,omitempty"`
	Upgrade        bool   `json:"upgrade,omitempty"`
	CounterUpgrade string `json:"counter_upgrade,omitempty"`

	// Items SSH and git cannot use ("name: why"; at most maxUnavailable
	// each, unlocked vault only). Git ones are logins and api-tokens with
	// a plain url.
	SSHUnavailable []string `json:"ssh_unavailable,omitempty"`
	GitUnavailable []string `json:"git_unavailable,omitempty"`
}

// maxUnavailable bounds Status.SSHUnavailable and GitUnavailable.
const maxUnavailable = 20

// UnlockInfo is the Data of a successful unlock.
type UnlockInfo struct {
	AlreadyUnlocked bool   `json:"already_unlocked,omitempty"`
	Weak            bool   `json:"weak,omitempty"`
	LogQuarantined  string `json:"log_quarantined,omitempty"` // tampered log moved here and rebased
	// EarlierQuarantined: logs that earlier, refused unlocks moved aside
	// (their notices are carried to this unlock; see missedQuarantine).
	EarlierQuarantined []string `json:"earlier_quarantined,omitempty"`
}

// EnrollInfo is the Data of a successful enroll-approve.
type EnrollInfo struct {
	Fingerprint string    `json:"fingerprint"`   // of the approved request (compare with the new machine)
	VaultFP     string    `json:"vault_fp"`      // vault fingerprint the new machine must confirm
	Vault       string    `json:"vault"`         // the saved vault (not to be copied: it holds the device slot)
	Out         string    `json:"out,omitempty"` // the transfer file to carry to the new machine
	Expires     time.Time `json:"expires"`       // transfer slot expiry
}

// TOTPInfo is the Data of a totp answer: how long the code (Response.Secret)
// stays valid, its length and the code period, in seconds.
type TOTPInfo struct {
	SecondsLeft int `json:"seconds_left"`
	Digits      int `json:"digits"`
	Period      int `json:"period"`
}

// FieldMeta describes one field of an item: its name, kind and level, and
// for plain non-file fields the value. File bytes never travel in it (a
// 16 MiB item would exceed maxResponse): reveal-field releases them.
type FieldMeta struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Level         string `json:"level"`
	Value         string `json:"value,omitempty"`     // plain non-file fields (list and show)
	FileName      string `json:"file_name,omitempty"` // file fields
	Size          int    `json:"size,omitempty"`      // plain and secret file fields: byte length
	BelowTemplate bool   `json:"below_template,omitempty"`
}

// ItemMeta is an item's metadata: every field's descriptor and the values
// of its plain non-file fields; never a secret or locked value, never file
// bytes.
type ItemMeta struct {
	ID           string      `json:"id"`
	Name         string      `json:"name"`
	Type         string      `json:"type"`
	Tags         []string    `json:"tags,omitempty"`
	Fields       []FieldMeta `json:"fields,omitempty"`
	Locked       bool        `json:"locked,omitempty"`
	LockVersion  uint64      `json:"lock_version,omitempty"`
	Unavailable  []string    `json:"unavailable,omitempty"` // "ssh: private key is locked", "git: password is locked"
	Policy       string      `json:"policy"`
	GraceMinutes int         `json:"grace_minutes,omitempty"`
	// AppUnlock: the item's locked SSH key or git field may be used once
	// per approval through the desktop app (item-app-unlock).
	AppUnlock bool      `json:"app_unlock,omitempty"`
	Version   uint64    `json:"version"`
	Created   time.Time `json:"created"`
	Updated   time.Time `json:"updated"`
	// AuditError (put only): the change is saved, but an audit entry for
	// it could not be written (as Data.audit_error of other changes).
	AuditError string `json:"audit_error,omitempty"`
}

// Plain returns the value of the plain non-file field called name, or "".
func (m ItemMeta) Plain(name string) string {
	f, ok := m.Field(name)
	if !ok || f.Level != string(vault.LevelPlain) || f.Kind == string(vault.KindFile) {
		return ""
	}
	return f.Value
}

// Field returns the descriptor of the field called name.
func (m ItemMeta) Field(name string) (FieldMeta, bool) {
	for _, f := range m.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return FieldMeta{}, false
}

// fieldMeta describes field f of it; with value, a plain non-file value is
// included.
func fieldMeta(it vault.Item, f vault.Field, value bool) FieldMeta {
	fm := FieldMeta{Name: f.Name, Kind: string(f.Kind), Level: string(f.Level), FileName: f.FileName,
		BelowTemplate: it.BelowTemplate(f.Name)}
	if f.Kind == vault.KindFile {
		fm.Size = f.Size
	} else if value && f.Level == vault.LevelPlain {
		fm.Value = string(f.Value)
	}
	return fm
}

func metaOf(it vault.Item) ItemMeta {
	m := ItemMeta{ID: it.ID, Name: it.Name, Type: string(it.Type), Tags: it.Tags,
		Policy: it.Policy.Mode, GraceMinutes: it.Policy.GraceMinutes, AppUnlock: it.AppUnlock, Version: it.Version,
		Created: it.Created, Updated: it.Updated}
	for _, f := range it.Fields {
		m.Fields = append(m.Fields, fieldMeta(it, f, true))
	}
	if it.Lock != nil {
		m.Locked, m.LockVersion = true, it.Lock.Version
	}
	if it.Type == vault.TypeSSHKey {
		if ok, why := vault.SSHUsable(it); !ok {
			m.Unavailable = append(m.Unavailable, "ssh: "+why)
		}
	}
	if _, ok, why := gitField(it); !ok && why != "" {
		m.Unavailable = append(m.Unavailable, "git: "+why)
	}
	return m
}

// FieldInfo is the Data of reveal-field and copy-field: the item and the
// released field's descriptor (without a Value: the value is the
// Response's Secret).
type FieldInfo struct {
	Item  ItemMeta  `json:"item"`
	Field FieldMeta `json:"field"`
}

// TypeMeta is one catalogue type (Data of types): its Main field and the
// template fields (Name, Kind and Level only).
type TypeMeta struct {
	Type   string      `json:"type"`
	Main   string      `json:"main,omitempty"`
	Fields []FieldMeta `json:"fields,omitempty"`
}

// ListFilter narrows list: Type (a v1 alias is accepted), Tag (exact), and
// Text, a case-insensitive substring of the name, a tag or a plain non-file
// value. Empty members do not filter.
type ListFilter struct{ Type, Tag, Text string }

func (f ListFilter) args() map[string]string {
	a := map[string]string{}
	for k, v := range map[string]string{"type": f.Type, "tag": f.Tag, "text": f.Text} {
		if v != "" {
			a[k] = v
		}
	}
	return a
}

// FieldSpec is one field of a put's field list. Kind and Level are vault
// kind and level names; From (optional) names the existing field whose
// value this one keeps when the put gives none (a rename); FileName is for
// file fields ("" keeps the kept file's name).
type FieldSpec struct{ Name, Kind, Level, From, FileName string }

// PutArgs describes a put. With ID empty a new item is created (Name and
// Type required; the v1 type names password, note and token are accepted
// for login, secure-note and api-token). With ID set, the item is updated:
// empty Name/Type/Policy keep the current value and a non-nil Tags
// replaces the tags. Fields is the item's complete ordered field list
// (fields not listed are removed); nil keeps the list as it is. Every
// field value travels in the request's Secret as a part "value.NAME"
// (plain ones too: they may exceed the argument bound); a field given no
// value keeps the current value of From, else of its own name.
type PutArgs struct {
	ID, Name, Type string
	Tags           []string
	Policy         string // "confirm" | "grace"
	GraceMinutes   int
	Fields         []FieldSpec
}

// Put argument keys: "fields" (the comma-joined ordered names, present iff
// Fields is not nil), and for each field "field.NAME" = KIND:LEVEL[:FROM]
// and, for file fields, "filename.NAME".
const (
	argFields      = "fields"
	fieldPrefix    = "field."
	fileNamePrefix = "filename."
)

func (p PutArgs) args() map[string]string {
	a := map[string]string{}
	set := func(k, v string) {
		if v != "" {
			a[k] = v
		}
	}
	set("id", p.ID)
	set("name", p.Name)
	set("type", p.Type)
	set("policy", p.Policy)
	if p.GraceMinutes != 0 {
		a["grace-minutes"] = strconv.Itoa(p.GraceMinutes)
	}
	if p.Tags != nil {
		a["tags"] = strings.Join(p.Tags, ",")
	}
	if p.Fields != nil {
		names := make([]string, len(p.Fields))
		for i, f := range p.Fields {
			names[i] = f.Name
			spec := f.Kind + ":" + f.Level
			if f.From != "" {
				spec += ":" + f.From
			}
			a[fieldPrefix+f.Name] = spec
			set(fileNamePrefix+f.Name, f.FileName)
		}
		a[argFields] = strings.Join(names, ",")
	}
	return a
}

// Line and size bounds. maxRequestSecret bounds a request's decoded
// Secret: one maximum-size file field plus framing and small fields (a
// put with two large files is refused; add them one per put). maxLine
// bounds one request line (and what the agent reads): base64 of
// maxRequestSecret plus 256 KiB of JSON and arguments. Responses may be up
// to maxResponse (B-16: a list of many large items, an audit-show tail of
// escaped entries); the agent refuses to send more. auditShowLine is the
// bound audit-show keeps its answers under (its pre-v2 limit).
const (
	maxRequestSecret = vault.MaxFileValue + 64<<10
	maxLine          = (maxRequestSecret+2)/3*4 + 256<<10
	maxResponse      = 16 << 20
	auditShowLine    = 1 << 20
)

// lineReader reads newline-terminated lines of at most maxLine bytes through
// a small read buffer, accumulating a line in a buffer it owns, so every
// byte that carried a secret can be wiped (unlike bufio's internal buffer).
type lineReader struct {
	src  io.Reader
	rd   []byte
	r, w int
	line []byte
	max  int
}

func newLineReader(src io.Reader) *lineReader { return newLineReaderMax(src, maxLine) }

func newLineReaderMax(src io.Reader, max int) *lineReader {
	return &lineReader{src: src, rd: make([]byte, 4096), max: max}
}

func (l *lineReader) add(p []byte) {
	if len(l.line)+len(p) > cap(l.line) {
		n := make([]byte, len(l.line), max(2*cap(l.line), len(l.line)+len(p), 256))
		copy(n, l.line)
		secmem.Wipe(l.line)
		l.line = n
	}
	l.line = append(l.line, p...)
}

// readLine returns the next line (with its '\n'), aliasing an internal
// buffer the caller must wipe once decoded. A line longer than the
// reader's limit yields ErrBadRequest.
func (l *lineReader) readLine() ([]byte, error) {
	l.line = l.line[:0]
	for {
		if l.r < l.w {
			chunk := l.rd[l.r:l.w]
			i := bytes.IndexByte(chunk, '\n')
			if i >= 0 {
				chunk = chunk[:i+1]
			}
			l.add(chunk)
			secmem.Wipe(chunk)
			l.r += len(chunk)
			if len(l.line) > l.max {
				secmem.Wipe(l.line)
				return nil, ErrBadRequest
			}
			if i >= 0 {
				return l.line, nil
			}
		}
		n, err := l.src.Read(l.rd)
		l.r, l.w = 0, n
		if n == 0 && err != nil {
			if len(l.line) > 0 {
				secmem.Wipe(l.line)
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

// wipe clears both buffers (call when the connection is done).
func (l *lineReader) wipe() {
	secmem.Wipe(l.rd)
	secmem.Wipe(l.line[:cap(l.line)])
}

// errMsgTooLarge: writeMsg was given a message over maxResponse.
var errMsgTooLarge = errors.New("agent: message too large to send")

// writeMsg writes v (whose own secret field must be nil) as one JSON line,
// splicing in "secret":"<base64>" by hand. encoding/json's pooled encode
// buffers are never wiped, so secret bytes must not pass through them; the
// line is built in a private buffer that is wiped after the write. A
// message no reader accepts (over maxResponse, the largest line either side
// reads) is refused before anything is allocated or written.
func writeMsg(w io.Writer, v any, secret []byte) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxResponse || len(secret) > maxResponse {
		return errMsgTooLarge
	}
	enc := base64.StdEncoding
	buf := make([]byte, 0, len(b)+enc.EncodedLen(len(secret))+16)
	if len(secret) == 0 {
		buf = append(buf, b...)
	} else {
		buf = append(buf, b[:len(b)-1]...) // drop '}'
		if len(b) > 2 {
			buf = append(buf, ',')
		}
		buf = append(buf, `"secret":"`...)
		n := len(buf)
		buf = buf[:n+enc.EncodedLen(len(secret))]
		enc.Encode(buf[n:], secret)
		buf = append(buf, '"', '}')
	}
	buf = append(buf, '\n') // capacity reserved: no reallocation
	_, err = w.Write(buf)
	secmem.Wipe(buf)
	return err
}

func writeResponse(w io.Writer, r Response) error {
	sec := r.Secret
	r.Secret = nil
	return writeMsg(w, r, sec)
}

func writeRequest(w io.Writer, q Request) error {
	sec := q.Secret
	q.Secret = nil
	return writeMsg(w, q, sec)
}
