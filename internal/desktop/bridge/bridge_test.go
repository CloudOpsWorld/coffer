package bridge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"coffer/internal/agent"
	"coffer/internal/audit"
	"coffer/internal/desktop/ui"
)

// fakeAgent records every call and every []byte it is given, and returns
// fresh slices it keeps so the test can check they were wiped.
type fakeAgent struct {
	calls    []string
	got      [][]byte // every secret argument received
	returned [][]byte // every secret slice handed back
	err      error
	item     agent.ItemMeta
	putArgs  agent.PutArgs
	putVals  map[string][]byte
	request  string // the last unlock-once / unlock-cancel request id
	lockSeen []byte // a copy of the lock password unlock-once got
}

func (f *fakeAgent) call(name string, secrets ...[]byte) {
	f.calls = append(f.calls, name)
	for _, s := range secrets {
		if s != nil {
			f.got = append(f.got, s)
		}
	}
}

func (f *fakeAgent) secret(v string) []byte {
	b := []byte(v)
	f.returned = append(f.returned, b)
	return b
}

func (f *fakeAgent) Status() (agent.Status, error) {
	f.call("Status")
	return agent.Status{Unlocked: true, Vault: "v"}, f.err
}
func (f *fakeAgent) Unlock(p []byte) (agent.UnlockInfo, error) {
	f.call("Unlock", p)
	return agent.UnlockInfo{}, f.err
}
func (f *fakeAgent) Lock() error { f.call("Lock"); return f.err }
func (f *fakeAgent) List(fl agent.ListFilter) ([]agent.ItemMeta, error) {
	f.call("List")
	return []agent.ItemMeta{f.item}, f.err
}
func (f *fakeAgent) Show(n string) (agent.ItemMeta, error) { f.call("Show"); return f.item, f.err }
func (f *fakeAgent) Types() ([]agent.TypeMeta, error)      { f.call("Types"); return nil, f.err }
func (f *fakeAgent) RevealField(n, fl string, lp []byte) ([]byte, agent.FieldInfo, error) {
	f.call("RevealField", lp)
	if f.err != nil {
		return nil, agent.FieldInfo{}, f.err
	}
	return f.secret("s3cret-value"), agent.FieldInfo{Item: f.item, Field: agent.FieldMeta{Name: fl, Kind: "file", FileName: "key.pem"}}, nil
}
func (f *fakeAgent) CopyField(n, fl string, lp []byte) ([]byte, agent.FieldInfo, error) {
	f.call("CopyField", lp)
	if f.err != nil {
		return nil, agent.FieldInfo{}, f.err
	}
	return f.secret("s3cret-value"), agent.FieldInfo{Field: agent.FieldMeta{Name: fl}}, nil
}
func (f *fakeAgent) TOTP(n, fl string, lp []byte) ([]byte, agent.TOTPInfo, error) {
	f.call("TOTP", lp)
	if f.err != nil {
		return nil, agent.TOTPInfo{}, f.err
	}
	return f.secret("123456"), agent.TOTPInfo{SecondsLeft: 12, Digits: 6, Period: 30}, nil
}
func (f *fakeAgent) Put(p agent.PutArgs, v map[string][]byte, lp, nlp []byte) (agent.ItemMeta, error) {
	f.call("Put", lp, nlp)
	for _, b := range v {
		f.got = append(f.got, b)
	}
	f.putArgs, f.putVals = p, map[string][]byte{}
	for k, b := range v {
		f.putVals[k] = bytes.Clone(b)
	}
	return f.item, f.err
}
func (f *fakeAgent) ItemLockSet(n string, fl []string, np []byte) error {
	f.call("ItemLockSet", np)
	return f.err
}
func (f *fakeAgent) ItemLockChange(n string, op, np []byte) error {
	f.call("ItemLockChange", op, np)
	return f.err
}
func (f *fakeAgent) ItemLockRemove(n string, p []byte) error {
	f.call("ItemLockRemove", p)
	return f.err
}
func (f *fakeAgent) Delete(n string) error   { f.call("Delete"); return f.err }
func (f *fakeAgent) Backup(out string) error { f.call("Backup:" + out); return f.err }
func (f *fakeAgent) AuditVerify() (audit.Report, error) {
	f.call("AuditVerify")
	return audit.Report{}, f.err
}
func (f *fakeAgent) AuditShow(n int) ([]audit.Event, error) {
	f.call(fmt.Sprint("AuditShow:", n))
	return nil, f.err
}
func (f *fakeAgent) ItemHistory(n string, s time.Time, l int) (audit.History, error) {
	f.call("ItemHistory")
	return audit.History{}, f.err
}
func (f *fakeAgent) UICapture(ex bool) error { f.call(fmt.Sprint("UICapture:", ex)); return f.err }
func (f *fakeAgent) SetAppUnlock(n string, on bool) error {
	f.call(fmt.Sprint("SetAppUnlock:", n, ":", on))
	return f.err
}
func (f *fakeAgent) UnlockOnce(req string, lp []byte) error {
	f.call("UnlockOnce", lp)
	f.request, f.lockSeen = req, bytes.Clone(lp)
	return f.err
}
func (f *fakeAgent) UnlockCancel(req string) error {
	f.call("UnlockCancel")
	f.request = req
	return f.err
}

type fakeHost struct {
	copied, saved []byte
	files         map[string][]byte
	opened        []string
	capture       []bool
}

func (h *fakeHost) Copy(s []byte) error {
	h.copied = bytes.Clone(s)
	clear(s)
	return nil
}
func (h *fakeHost) SaveFile(name string, d []byte) (bool, error) {
	h.saved = bytes.Clone(d)
	clear(d)
	return true, nil
}
func (h *fakeHost) OpenFile() (string, string, int, bool, error) {
	if h.files == nil {
		h.files = map[string][]byte{}
	}
	h.files["tok1"] = []byte("FILEBYTES")
	return "tok1", "a.pem", 9, true, nil
}
func (h *fakeHost) TakeFile(t string) ([]byte, bool) {
	b, ok := h.files[t]
	delete(h.files, t)
	return b, ok
}
func (h *fakeHost) ChooseBackupPath() (string, bool, error) { return `C:\b\v.cbk`, true, nil }
func (h *fakeHost) OpenURL(u string) error                  { h.opened = append(h.opened, u); return nil }
func (h *fakeHost) SetCaptureExcluded(on bool) error {
	h.capture = append(h.capture, on)
	return nil
}
func (h *fakeHost) Notes() []string { return []string{"capture excluded"} }

const page = ui.Origin + "index.html"

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func do(t *testing.T, b *Bridge, msg string) Reply {
	t.Helper()
	m := []byte(msg)
	out := b.Handle(m, page, true)
	var r Reply
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("reply %q: %v", out, err)
	}
	return r
}

func TestBridgeRefuses(t *testing.T) {
	big := `{"id":1,"action":"show","args":{"item":"` + strings.Repeat("a", MaxMessage) + `"}}`
	for name, c := range map[string]struct {
		msg, origin string
		top         bool
	}{
		"unknown action":     {`{"id":1,"action":"exec","args":{}}`, page, true},
		"too big":            {big, page, true},
		"invalid json":       {`{"id":1,"action":`, page, true},
		"sub-frame":          {`{"id":1,"action":"status"}`, page, false},
		"other origin":       {`{"id":1,"action":"status"}`, "https://example.com/", true},
		"lookalike origin":   {`{"id":1,"action":"status"}`, "https://app.coffer.invalid.evil.com/", true},
		"missing item":       {`{"id":1,"action":"show","args":{}}`, page, true},
		"missing pass":       {`{"id":1,"action":"unlock","args":{}}`, page, true},
		"wrong type":         {`{"id":1,"action":"show","args":{"item":5}}`, page, true},
		"wrong capture type": {`{"id":1,"action":"capture","args":{"excluded":"yes"}}`, page, true},
		"pass not base64":    {`{"id":1,"action":"unlock","args":{"pass":"%%%"}}`, page, true},
		"unknown arg":        {`{"id":1,"action":"show","args":{"item":"a","x":1}}`, page, true},
		"audit-show 0":       {`{"id":1,"action":"audit-show","args":{"last":0}}`, page, true},
		"audit-show 1001":    {`{"id":1,"action":"audit-show","args":{"last":1001}}`, page, true},
		"open-url js":        {`{"id":1,"action":"open-url","args":{"url":"javascript:alert(1)"}}`, page, true},
		"open-url file":      {`{"id":1,"action":"open-url","args":{"url":"file:///C:/x"}}`, page, true},
		"open-url userinfo":  {`{"id":1,"action":"open-url","args":{"url":"https://a@evil.example/"}}`, page, true},
		"open-url quote":     {`{"id":1,"action":"open-url","args":{"url":"https://a.example/\" x"}}`, page, true},
		"open-url space":     {`{"id":1,"action":"open-url","args":{"url":"https://a.example/a b"}}`, page, true},
		"open-url no host":   {`{"id":1,"action":"open-url","args":{"url":"https:///x"}}`, page, true},
		"open-url bad port":  {`{"id":1,"action":"open-url","args":{"url":"https://a.example:x/"}}`, page, true},
		"open-url backslash": {`{"id":1,"action":"open-url","args":{"url":"https://a.example\\@evil/"}}`, page, true},
		"unissued token":     {`{"id":1,"action":"put","args":{"name":"a","type":"file","files":{"file":"tok9"}}}`, page, true},
		"args to status":     {`{"id":1,"action":"status","args":{"x":1}}`, page, true},
	} {
		t.Run(name, func(t *testing.T) {
			a := &fakeAgent{}
			out := New(a, &fakeHost{}).Handle([]byte(c.msg), c.origin, c.top)
			var r Reply
			if err := json.Unmarshal(out, &r); err != nil {
				t.Fatalf("reply %q: %v", out, err)
			}
			if r.OK || r.Code != "bad-request" {
				t.Fatalf("reply %+v, want bad-request", r)
			}
			if len(a.calls) != 0 {
				t.Fatalf("agent called: %v", a.calls)
			}
		})
	}
}

func TestReplyEchoesID(t *testing.T) {
	r := do(t, New(&fakeAgent{}, &fakeHost{}), `{"id":42,"action":"status"}`)
	if !r.OK || r.ID != 42 {
		t.Fatalf("%+v", r)
	}
}

func TestCopyNeverReturnsValue(t *testing.T) {
	a, h := &fakeAgent{}, &fakeHost{}
	out := New(a, h).Handle([]byte(`{"id":1,"action":"copy","args":{"item":"x","field":"password"}}`), page, true)
	if bytes.Contains(out, []byte("s3cret")) || bytes.Contains(out, []byte(b64("s3cret-value"))) {
		t.Fatalf("reply carries the value: %s", out)
	}
	if string(h.copied) != "s3cret-value" {
		t.Fatalf("host got %q", h.copied)
	}
	assertZero(t, a.returned)
	var r Reply
	json.Unmarshal(out, &r)
	if !r.OK || fmt.Sprint(r.Data) != "map[clearsIn:30]" {
		t.Fatalf("%+v", r)
	}
}

func TestSaveFileNeverReturnsBytes(t *testing.T) {
	a, h := &fakeAgent{}, &fakeHost{}
	out := New(a, h).Handle([]byte(`{"id":1,"action":"save-file","args":{"item":"x","field":"file"}}`), page, true)
	if bytes.Contains(out, []byte("s3cret")) || bytes.Contains(out, []byte(b64("s3cret-value"))) {
		t.Fatalf("reply carries the bytes: %s", out)
	}
	if string(h.saved) != "s3cret-value" {
		t.Fatalf("host got %q", h.saved)
	}
	assertZero(t, a.returned)
}

func TestRevealRefusesFileField(t *testing.T) {
	a := &fakeAgent{item: agent.ItemMeta{Name: "x", Fields: []agent.FieldMeta{{Name: "file", Kind: "file"}, {Name: "description", Kind: "text"}}}}
	r := do(t, New(a, &fakeHost{}), `{"id":1,"action":"reveal","args":{"item":"x","field":"file"}}`)
	if r.OK || r.Code != "bad-request" {
		t.Fatalf("%+v", r)
	}
	for _, c := range a.calls {
		if c == "RevealField" {
			t.Fatal("RevealField was called for a file field")
		}
	}
	r = do(t, New(a, &fakeHost{}), `{"id":2,"action":"reveal","args":{"item":"x","field":"description"}}`)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	assertZero(t, a.returned)
}

func TestSecretsWiped(t *testing.T) {
	for _, msg := range []string{
		`{"id":1,"action":"unlock","args":{"pass":"` + b64("passphrase") + `"}}`,
		`{"id":1,"action":"put","args":{"name":"n","type":"login","values":{"password":"` + b64("pw") + `","username":"` + b64("me") +
			`"},"lock":"` + b64("old") + `","newLock":"` + b64("new") + `"}}`,
		`{"id":1,"action":"lock-change","args":{"item":"n","lock":"` + b64("old") + `","newLock":"` + b64("new") + `"}}`,
		`{"id":1,"action":"lock-set","args":{"item":"n","fields":["password"],"newLock":"` + b64("new") + `"}}`,
		`{"id":1,"action":"lock-remove","args":{"item":"n","lock":"` + b64("old") + `"}}`,
		`{"id":1,"action":"reveal","args":{"item":"n","field":"password","lock":"` + b64("old") + `"}}`,
	} {
		a := &fakeAgent{item: agent.ItemMeta{Fields: []agent.FieldMeta{{Name: "password", Kind: "secret"}}}}
		m := []byte(msg)
		r := New(a, &fakeHost{}).Handle(m, page, true)
		if !bytes.Contains(r, []byte(`"ok":true`)) {
			t.Fatalf("%s: %s", msg, r)
		}
		if len(a.got) == 0 {
			t.Fatalf("%s: agent got no secrets", msg)
		}
		assertZero(t, a.got)
		assertZero(t, a.returned)
		assertZero(t, [][]byte{m})
	}
}

func TestErrorCodes(t *testing.T) {
	for err, code := range map[error]string{
		agent.ErrLocked:               "locked",
		agent.ErrDenied:               "denied",
		agent.ErrPresenceUnavailable:  "presence-unavailable",
		agent.ErrLockedOut:            "locked-out",
		agent.ErrDeviceUnavailable:    "device-unavailable",
		agent.ErrLockPasswordRequired: "lock-password-required",
		agent.ErrWrongLockPassword:    "wrong-lock-password",
		agent.ErrItemLocked:           "item-locked",
		agent.ErrNotFound:             "not-found",
		agent.ErrConflict:             "conflict",
		agent.ErrBusy:                 "busy",
		agent.ErrLogStalled:           "busy",
		agent.ErrAuditTampered:        "audit-tampered",
		agent.ErrBadRequest:           "bad-request",
		agent.ErrWrongPassphrase:      "wrong-passphrase",
		errors.New("disk on fire"):    "error",
	} {
		wrapped := fmt.Errorf("agent: %w", err)
		r := do(t, New(&fakeAgent{err: wrapped}, &fakeHost{}), `{"id":1,"action":"lock"}`)
		if r.OK || r.Code != code || r.Err != wrapped.Error() {
			t.Errorf("%v: %+v, want code %s", err, r, code)
		}
	}
}

func TestPutWithAttachedFile(t *testing.T) {
	a, h := &fakeAgent{}, &fakeHost{}
	b := New(a, h)
	r := do(t, b, `{"id":1,"action":"attach-file"}`)
	if !r.OK || fmt.Sprint(r.Data) != "map[name:a.pem size:9 token:tok1]" {
		t.Fatalf("%+v", r)
	}
	put := `{"id":2,"action":"put","args":{"name":"k","type":"file","fields":[{"name":"file","kind":"file","fileName":"a.pem"}],"files":{"file":"tok1"}}}`
	if r := do(t, b, put); !r.OK {
		t.Fatalf("%+v", r)
	}
	if string(a.putVals["file"]) != "FILEBYTES" || a.putArgs.Fields[0].FileName != "a.pem" {
		t.Fatalf("put got %q %+v", a.putVals, a.putArgs)
	}
	assertZero(t, a.got)
	n := len(a.calls)
	if r := do(t, b, put); r.OK || r.Code != "bad-request" {
		t.Fatalf("second use: %+v", r)
	}
	if len(a.calls) != n {
		t.Fatal("agent called on a reused token")
	}
}

func TestPutTagsAndFieldsNilVsEmpty(t *testing.T) {
	a := &fakeAgent{}
	b := New(a, &fakeHost{})
	do(t, b, `{"id":1,"action":"put","args":{"id":"i1"}}`)
	if a.putArgs.Tags != nil || a.putArgs.Fields != nil {
		t.Fatalf("absent tags/fields must stay nil (keep): %+v", a.putArgs)
	}
	do(t, b, `{"id":1,"action":"put","args":{"id":"i1","tags":[]}}`)
	if a.putArgs.Tags == nil || len(a.putArgs.Tags) != 0 {
		t.Fatalf("empty tags must be non-nil (clear): %+v", a.putArgs)
	}
}

func TestActionsReachAgentAndHost(t *testing.T) {
	a, h := &fakeAgent{}, &fakeHost{}
	b := New(a, h)
	for msg, call := range map[string]string{
		`{"id":1,"action":"lock"}`:                                                       "Lock",
		`{"id":1,"action":"list","args":{"type":"login"}}`:                               "List",
		`{"id":1,"action":"types"}`:                                                      "Types",
		`{"id":1,"action":"totp","args":{"item":"x"}}`:                                   "TOTP",
		`{"id":1,"action":"delete","args":{"item":"x"}}`:                                 "Delete",
		`{"id":1,"action":"history","args":{"item":"x","limit":10}}`:                     "ItemHistory",
		`{"id":1,"action":"audit-verify"}`:                                               "AuditVerify",
		`{"id":1,"action":"audit-show","args":{"last":50}}`:                              "AuditShow:50",
		`{"id":1,"action":"backup"}`:                                                     `Backup:C:\b\v.cbk`,
		`{"id":1,"action":"capture","args":{"excluded":false}}`:                          "UICapture:false",
		`{"id":1,"action":"history","args":{"item":"x","since":"2026-01-02T00:00:00Z"}}`: "ItemHistory",
	} {
		a.calls = nil
		if r := do(t, b, msg); !r.OK {
			t.Fatalf("%s: %+v", msg, r)
		}
		if len(a.calls) != 1 || a.calls[0] != call {
			t.Fatalf("%s: calls %v, want %s", msg, a.calls, call)
		}
	}
	if len(h.capture) != 1 || h.capture[0] {
		t.Fatalf("host capture %v", h.capture)
	}
	if r := do(t, b, `{"id":1,"action":"open-url","args":{"url":"https://example.com:8443/help?q=a&b=c#top"}}`); !r.OK || len(h.opened) != 1 {
		t.Fatalf("%+v %v", r, h.opened)
	}
	r := do(t, b, `{"id":1,"action":"totp","args":{"item":"x"}}`)
	if fmt.Sprint(r.Data) != "map[code:123456 digits:6 period:30 secondsLeft:12]" {
		t.Fatalf("totp %+v", r.Data)
	}
	assertZero(t, a.returned)
}

func assertZero(t *testing.T, bs [][]byte) {
	t.Helper()
	for i, b := range bs {
		for _, c := range b {
			if c != 0 {
				t.Fatalf("buffer %d not wiped: %q", i, b)
			}
		}
	}
}

// TestCaptureBlockWithoutAudit: turning capture exclusion back on never
// depends on the audit write; turning it off still does (final review,
// Important 2).
func TestCaptureBlockWithoutAudit(t *testing.T) {
	a, h := &fakeAgent{err: errors.New("agent unreachable")}, &fakeHost{}
	b := New(a, h)
	if r := do(t, b, `{"id":1,"action":"capture","args":{"excluded":true}}`); !r.OK {
		t.Fatalf("block refused: %+v", r)
	}
	if len(h.capture) != 1 || !h.capture[0] {
		t.Fatalf("host capture %v, want [true]", h.capture)
	}
	if r := do(t, b, `{"id":2,"action":"capture","args":{"excluded":false}}`); r.OK {
		t.Fatalf("allow went through without the audit entry: %+v", r)
	}
	if len(h.capture) != 1 {
		t.Fatalf("host capture %v: allowed without the audit entry", h.capture)
	}
}

const reqID = "0123456789abcdef0123456789abcdef"

func TestBridgeUnlockOnce(t *testing.T) {
	a := &fakeAgent{}
	b := New(a, &fakeHost{})
	r := do(t, b, `{"id":1,"action":"unlock-once","args":{"request":"`+reqID+`","lock":"`+b64("orchid-tandem")+`"}}`)
	if !r.OK || len(a.calls) != 1 || a.calls[0] != "UnlockOnce" {
		t.Fatalf("%+v calls %v", r, a.calls)
	}
	if a.request != reqID || string(a.lockSeen) != "orchid-tandem" {
		t.Fatalf("agent got %q %q", a.request, a.lockSeen)
	}
	assertZero(t, a.got) // the bridge's copy is wiped after the call
	for _, bad := range []string{
		`{"request":"` + reqID + `"}`,                                              // no lock
		`{"request":"` + reqID + `","lock":""}`,                                    // empty lock
		`{"request":"0123456789ABCDEF0123456789ABCDEF","lock":"` + b64("x") + `"}`, // upper case
		`{"request":"0123","lock":"` + b64("x") + `"}`,                             // short
		`{"request":"` + reqID + `","lock":"` + b64("x") + `","item":"n"}`,         // extra key
		`{"lock":"` + b64("x") + `"}`,                                              // no request
	} {
		a.calls = nil
		if r := do(t, b, `{"id":1,"action":"unlock-once","args":`+bad+`}`); r.OK || r.Code != codeBadRequest || len(a.calls) != 0 {
			t.Fatalf("%s: %+v calls %v", bad, r, a.calls)
		}
	}
	a.err, a.calls = errors.New("coffer agent: wrong lock password"), nil
	if r := do(t, b, `{"id":1,"action":"unlock-once","args":{"request":"`+reqID+`","lock":"`+b64("nope")+`"}}`); r.OK {
		t.Fatalf("agent error not passed on: %+v", r)
	}
	assertZero(t, a.got)
}

func TestBridgeUnlockCancel(t *testing.T) {
	a := &fakeAgent{}
	b := New(a, &fakeHost{})
	if r := do(t, b, `{"id":1,"action":"unlock-cancel","args":{"request":"`+reqID+`"}}`); !r.OK || a.request != reqID ||
		len(a.calls) != 1 || a.calls[0] != "UnlockCancel" {
		t.Fatalf("%+v calls %v req %q", r, a.calls, a.request)
	}
	for _, bad := range []string{`{}`, `{"request":"xyz"}`, `{"request":"` + reqID + `","lock":"` + b64("x") + `"}`} {
		a.calls = nil
		if r := do(t, b, `{"id":1,"action":"unlock-cancel","args":`+bad+`}`); r.OK || len(a.calls) != 0 {
			t.Fatalf("%s: %+v calls %v", bad, r, a.calls)
		}
	}
}

func TestBridgeAppUnlock(t *testing.T) {
	a := &fakeAgent{}
	b := New(a, &fakeHost{})
	for _, on := range []string{"true", "false"} {
		a.calls = nil
		if r := do(t, b, `{"id":1,"action":"app-unlock","args":{"item":"n","on":`+on+`}}`); !r.OK ||
			len(a.calls) != 1 || a.calls[0] != "SetAppUnlock:n:"+on {
			t.Fatalf("on=%s: %+v calls %v", on, r, a.calls)
		}
	}
	for _, bad := range []string{`{"item":"n"}`, `{"item":"n","on":"true"}`, `{"item":"n","on":1}`, `{"on":true}`,
		`{"item":"","on":true}`, `{"item":"n","on":null}`} {
		a.calls = nil
		if r := do(t, b, `{"id":1,"action":"app-unlock","args":`+bad+`}`); r.OK || len(a.calls) != 0 {
			t.Fatalf("%s: %+v calls %v", bad, r, a.calls)
		}
	}
}
