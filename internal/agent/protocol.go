// Package agent implements the coffer agent daemon and its control protocol.
//
// Wire format: one JSON Request per line from the client, answered by one
// JSON Response per line, over the user-only ipc endpoint. Secrets travel
// only in Request.Secret (unlock / passwd / rotate-recovery passphrases,
// put value) and Response.Secret (get, rotate-recovery); never in Args,
// Data or Err.
//
// Ops and their Args:
//
//	status                        Data: Status (does not count as activity)
//	unlock          Secret=pass   Data: UnlockInfo
//	lock
//	shutdown                      lock, then stop the agent (after answering)
//	list                          Data: []ItemMeta
//	show            name          Data: ItemMeta (no secret)
//	get             name          Data: ItemMeta, Secret: the value of the type's Main field
//	put             see PutArgs   Data: ItemMeta; Secret = new Main field value (nil on update keeps it)
//	delete          name
//	backup          out           (Save, then signed backup to out)
//	audit-verify                  Data: audit.Report
//	audit-show      last          Data: []audit.Event (newest `last`, default 20; unverified)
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
)

// ErrSSHEndpointInUse is returned by Serve when the SSH agent endpoint is
// held by another process (not a wire code).
var ErrSSHEndpointInUse = errors.New("agent: SSH agent endpoint in use")

// codes are the fixed Response.Err values. A code in detailCodes may be
// followed by ": <detail>"; Client methods return an error matching the code
// (errors.Is) that carries the detail. Every other code is matched exactly,
// so a free-form error that happens to start with a code word is not
// mistaken for it.
var codes = []error{ErrLocked, ErrDenied, ErrNotFound, ErrExists, ErrWrongPassphrase, ErrNotImplemented, ErrBadRequest, ErrConflict, ErrPresenceUnavailable, ErrAuditTampered, ErrLockedOut, ErrDeviceUnavailable}

// detailCodes are the codes that carry ": <detail>" on the wire.
var detailCodes = []error{ErrAuditTampered, ErrLockedOut, ErrDeviceUnavailable}

// Status describes the agent.
type Status struct {
	Unlocked    bool   `json:"unlocked"`
	Vault       string `json:"vault"`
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
}

// UnlockInfo is the Data of a successful unlock.
type UnlockInfo struct {
	AlreadyUnlocked bool   `json:"already_unlocked,omitempty"`
	Weak            bool   `json:"weak,omitempty"`
	LogQuarantined  string `json:"log_quarantined,omitempty"` // tampered log moved here and rebased
}

// EnrollInfo is the Data of a successful enroll-approve.
type EnrollInfo struct {
	Fingerprint string    `json:"fingerprint"`   // of the approved request (compare with the new machine)
	VaultFP     string    `json:"vault_fp"`      // vault fingerprint the new machine must confirm
	Vault       string    `json:"vault"`         // the saved vault (not to be copied: it holds the device slot)
	Out         string    `json:"out,omitempty"` // the transfer file to carry to the new machine
	Expires     time.Time `json:"expires"`       // transfer slot expiry
}

// ItemMeta is an item's non-secret metadata. Fields is the compat view of
// the item's plain (non-file) fields; secret and locked fields are not in it.
type ItemMeta struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Type         string            `json:"type"`
	Tags         []string          `json:"tags,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"`
	Policy       string            `json:"policy"`
	GraceMinutes int               `json:"grace_minutes,omitempty"`
	Version      uint64            `json:"version"`
	Created      time.Time         `json:"created"`
	Updated      time.Time         `json:"updated"`
}

func metaOf(it vault.Item) ItemMeta {
	return ItemMeta{ID: it.ID, Name: it.Name, Type: string(it.Type), Tags: it.Tags, Fields: plainFields(it),
		Policy: it.Policy.Mode, GraceMinutes: it.Policy.GraceMinutes, Version: it.Version,
		Created: it.Created, Updated: it.Updated}
}

// plainFields is the compat view of it's plain, non-file fields (nil if none).
func plainFields(it vault.Item) map[string]string {
	var m map[string]string
	for _, f := range it.Fields {
		if f.Level == vault.LevelPlain && f.Kind != vault.KindFile {
			if m == nil {
				m = map[string]string{}
			}
			m[f.Name] = string(f.Value)
		}
	}
	return m
}

// PutArgs describes a put. With ID empty a new item is created (Name and
// Type required; the v1 type names password, note and token are accepted
// for login, secure-note and api-token). With ID set, the item is updated:
// empty Name/Type/Policy keep the current value, a non-nil Tags replaces
// the tags, and Fields (plain fields only) are merged (an empty value
// deletes the field). The request's Secret is the type's Main field.
type PutArgs struct {
	ID, Name, Type string
	Tags           []string
	Fields         map[string]string
	Policy         string // "confirm" | "grace"
	GraceMinutes   int
}

const fieldPrefix = "field."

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
	for k, v := range p.Fields {
		a[fieldPrefix+k] = v
	}
	return a
}

// maxLine bounds one request line (and what the agent reads). Responses
// may be up to maxResponse (B-16: a list of many large items, an
// audit-show tail of escaped entries); the agent refuses to send more.
const (
	maxLine     = 1 << 20
	maxResponse = 16 << 20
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

// writeMsg writes v (whose own secret field must be nil) as one JSON line,
// splicing in "secret":"<base64>" by hand. encoding/json's pooled encode
// buffers are never wiped, so secret bytes must not pass through them; the
// line is built in a private buffer that is wiped after the write.
func writeMsg(w io.Writer, v any, secret []byte) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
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
