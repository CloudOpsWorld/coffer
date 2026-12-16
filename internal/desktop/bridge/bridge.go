// Package bridge maps the desktop page's messages to agent calls through a
// fixed action table (desktop spec §6, §8.4). The page asks; the agent
// decides. Nothing here holds a key or makes an access decision.
//
// Platform-independent: the host (window, clipboard, dialogs) and the agent
// are interfaces.
package bridge

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/desktop/ui"
)

// Agent is the part of agent.Client the app uses.
type Agent interface {
	Status() (agent.Status, error)
	Unlock(pass []byte) (agent.UnlockInfo, error)
	Lock() error
	List(f agent.ListFilter) ([]agent.ItemMeta, error)
	Show(nameOrID string) (agent.ItemMeta, error)
	Types() ([]agent.TypeMeta, error)
	RevealField(nameOrID, field string, lockPass []byte) ([]byte, agent.FieldInfo, error)
	CopyField(nameOrID, field string, lockPass []byte) ([]byte, agent.FieldInfo, error)
	TOTP(nameOrID, field string, lockPass []byte) ([]byte, agent.TOTPInfo, error)
	Put(p agent.PutArgs, values map[string][]byte, lockPass, newLockPass []byte) (agent.ItemMeta, error)
	ItemLockSet(nameOrID string, fields []string, newPass []byte) error
	ItemLockChange(nameOrID string, oldPass, newPass []byte) error
	ItemLockRemove(nameOrID string, pass []byte) error
	Delete(nameOrID string) error
	Backup(out string) error
	AuditVerify() (audit.Report, error)
	AuditShow(n int) ([]audit.Event, error)
	ItemHistory(nameOrID string, since time.Time, limit int) (audit.History, error)
	UICapture(excluded bool) error
	SetAppUnlock(nameOrID string, on bool) error
	UnlockOnce(request string, lockPass []byte) error
	UnlockCancel(request string) error
}

// Host is what the window around the page provides. Secrets passed to it
// are its to wipe; the bridge wipes them again afterwards.
type Host interface {
	Copy(secret []byte) error                                       // clipboard.CopyFor(…, 30*time.Second); wipes secret
	SaveFile(suggested string, data []byte) (saved bool, err error) // native dialog; wipes data
	OpenFile() (token, name string, size int, ok bool, err error)   // bytes stay host-side under token
	TakeFile(token string) ([]byte, bool)                           // once; for put
	ChooseBackupPath() (path string, ok bool, err error)
	OpenURL(u string) error // http/https only
	SetCaptureExcluded(on bool) error
	Notes() []string // host state for Status: capture exclusion, hotkey
}

// Message is one request from the page.
type Message struct {
	ID     uint32          `json:"id"`
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args"`
}

// Reply answers one Message.
type Reply struct {
	ID   uint32 `json:"id"`
	OK   bool   `json:"ok"`
	Code string `json:"code,omitempty"` // see errors.go
	Err  string `json:"err,omitempty"`  // the agent's text, never secret
	Data any    `json:"data,omitempty"`
}

// MaxMessage bounds one message from the page.
const MaxMessage = 256 << 10

// Bridge serves one page.
type Bridge struct {
	a      Agent
	h      Host
	tokens map[string]bool // attach-file tokens issued and not yet used
}

// New returns a bridge between the page, a and h.
func New(a Agent, h Host) *Bridge { return &Bridge{a: a, h: h, tokens: map[string]bool{}} }

// Handle decodes one message from the page and returns the reply JSON. It
// wipes msg. fromTop is false for a sub-frame; origin is the sender's
// document URI.
func (b *Bridge) Handle(msg []byte, origin string, fromTop bool) []byte {
	defer clear(msg)
	var m Message
	r := b.handle(msg, origin, fromTop, &m)
	clear(m.Args)
	r.ID = m.ID
	out, err := json.Marshal(r)
	if err != nil {
		out, _ = json.Marshal(Reply{ID: m.ID, Code: codeError, Err: "reply could not be encoded"})
	}
	return out
}

func (b *Bridge) handle(msg []byte, origin string, fromTop bool, m *Message) Reply {
	if len(msg) > MaxMessage {
		return refuse("message too large")
	}
	if !fromTop || !fromPage(origin) {
		return refuse("not from the app's page")
	}
	if err := json.Unmarshal(msg, m); err != nil {
		return refuse("invalid message")
	}
	act, ok := actions[m.Action]
	if !ok {
		return refuse("unknown action")
	}
	return act(b, m.Args)
}

// fromPage reports whether origin is a document of the app's own origin.
func fromPage(origin string) bool {
	rest, ok := strings.CutPrefix(origin, ui.Origin)
	return ok && !strings.ContainsAny(rest, "@\\")
}

var errBadArgs = errors.New("bad arguments")

// decode decodes args strictly into v (a pointer to a struct): unknown
// fields are refused; absent or null args decode as {}. json.Unmarshal (not
// a Decoder, which keeps its own copy of the input) hands secret fields
// slices of args itself, which Handle wipes.
func decode(args json.RawMessage, v any) error {
	if len(args) == 0 || string(args) == "null" {
		args = json.RawMessage("{}")
	}
	var keys map[string]ignored
	if err := json.Unmarshal(args, &keys); err != nil {
		return errBadArgs
	}
	known := fieldNames(v)
	for k := range keys {
		if !known[k] {
			return errBadArgs
		}
	}
	if err := json.Unmarshal(args, v); err != nil {
		return errBadArgs
	}
	return nil
}

// ignored skips a JSON value without copying it.
type ignored struct{}

func (*ignored) UnmarshalJSON([]byte) error { return nil }

// fieldNames returns the JSON names of the struct v points to.
func fieldNames(v any) map[string]bool {
	t := reflect.TypeOf(v).Elem()
	names := map[string]bool{}
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names[name] = true
		}
	}
	return names
}

func refuse(why string) Reply { return Reply{Code: codeBadRequest, Err: why} }

func ok(data any) Reply { return Reply{OK: true, Data: data} }

func fail(err error) Reply { return Reply{Code: code(err), Err: err.Error()} }
