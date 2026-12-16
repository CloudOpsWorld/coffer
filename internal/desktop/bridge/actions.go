package bridge

import (
	"encoding/json"
	"strings"
	"time"

	"coffer/internal/agent"
)

// clearsIn is how long a copied value stays on the clipboard, in seconds
// (desktop spec §8.5; the host's clipboard.CopyFor uses the same).
const clearsIn = 30

// actions is the whole of what the page may ask (desktop spec §8.4).
// Exactly these; anything else is refused.
var actions = map[string]func(b *Bridge, args json.RawMessage) Reply{
	"status":       (*Bridge).status,
	"unlock":       (*Bridge).unlock,
	"lock":         (*Bridge).lock,
	"list":         (*Bridge).list,
	"show":         (*Bridge).show,
	"types":        (*Bridge).types,
	"reveal":       (*Bridge).reveal,
	"copy":         (*Bridge).copy,
	"totp":         (*Bridge).totp,
	"save-file":    (*Bridge).saveFile,
	"attach-file":  (*Bridge).attachFile,
	"put":          (*Bridge).put,
	"lock-set":     (*Bridge).lockSet,
	"lock-change":  (*Bridge).lockChange,
	"lock-remove":  (*Bridge).lockRemove,
	"delete":       (*Bridge).delete,
	"history":      (*Bridge).history,
	"audit-verify": (*Bridge).auditVerify,
	"audit-show":   (*Bridge).auditShow,
	"backup":       (*Bridge).backup,
	"open-url":     (*Bridge).openURL,
	"capture":      (*Bridge).capture,
	// One-use unlock (desktop spec §10): the agent decides; the page only
	// passes on the user's answer to a held request.
	"app-unlock":    (*Bridge).appUnlock,
	"unlock-once":   (*Bridge).unlockOnce,
	"unlock-cancel": (*Bridge).unlockCancel,
}

type noArgs struct{}

type itemArgs struct {
	Item string `json:"item"`
}

type fieldArgs struct {
	Item  string `json:"item"`
	Field string `json:"field"`
	Lock  secret `json:"lock"`
}

// noArg decodes args that must be empty.
func noArg(args json.RawMessage) bool { return decode(args, &noArgs{}) == nil }

func (b *Bridge) status(args json.RawMessage) Reply {
	if !noArg(args) {
		return refuse("bad arguments")
	}
	st, err := b.a.Status()
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{"agent": st, "host": b.h.Notes()})
}

func (b *Bridge) unlock(args json.RawMessage) Reply {
	var a struct {
		Pass secret `json:"pass"`
	}
	err := decode(args, &a)
	defer wipe(a.Pass)
	if err != nil || a.Pass == nil {
		return refuse("bad arguments")
	}
	info, err := b.a.Unlock(a.Pass)
	if err != nil {
		return fail(err)
	}
	return ok(info)
}

func (b *Bridge) lock(args json.RawMessage) Reply {
	if !noArg(args) {
		return refuse("bad arguments")
	}
	if err := b.a.Lock(); err != nil {
		return fail(err)
	}
	return ok(nil)
}

func (b *Bridge) list(args json.RawMessage) Reply {
	var a struct {
		Type string `json:"type"`
		Tag  string `json:"tag"`
	}
	if decode(args, &a) != nil {
		return refuse("bad arguments")
	}
	items, err := b.a.List(agent.ListFilter{Type: a.Type, Tag: a.Tag})
	if err != nil {
		return fail(err)
	}
	if items == nil {
		items = []agent.ItemMeta{}
	}
	return ok(items)
}

func (b *Bridge) show(args json.RawMessage) Reply {
	var a itemArgs
	if decode(args, &a) != nil || a.Item == "" {
		return refuse("bad arguments")
	}
	m, err := b.a.Show(a.Item)
	if err != nil {
		return fail(err)
	}
	return ok(m)
}

func (b *Bridge) types(args json.RawMessage) Reply {
	if !noArg(args) {
		return refuse("bad arguments")
	}
	ts, err := b.a.Types()
	if err != nil {
		return fail(err)
	}
	return ok(ts)
}

// reveal returns a field's value to the page, for display. File fields are
// refused before any prompt: their bytes go to a file (save-file).
func (b *Bridge) reveal(args json.RawMessage) Reply {
	var a fieldArgs
	err := decode(args, &a)
	defer wipe(a.Lock)
	if err != nil || a.Item == "" || a.Field == "" {
		return refuse("bad arguments")
	}
	m, err := b.a.Show(a.Item)
	if err != nil {
		return fail(err)
	}
	for _, f := range m.Fields {
		if f.Name == a.Field && f.Kind == "file" {
			return refuse("a file field is saved to a file, not revealed")
		}
	}
	v, info, err := b.a.RevealField(a.Item, a.Field, a.Lock)
	defer wipe(v)
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{"value": string(v), "field": info.Field})
}

// copy puts a field's value on the clipboard; the page never sees it.
func (b *Bridge) copy(args json.RawMessage) Reply {
	var a fieldArgs
	err := decode(args, &a)
	defer wipe(a.Lock)
	if err != nil || a.Item == "" {
		return refuse("bad arguments")
	}
	v, _, err := b.a.CopyField(a.Item, a.Field, a.Lock)
	defer wipe(v)
	if err != nil {
		return fail(err)
	}
	if err := b.h.Copy(v); err != nil {
		return fail(err)
	}
	return ok(map[string]any{"clearsIn": clearsIn})
}

func (b *Bridge) totp(args json.RawMessage) Reply {
	var a fieldArgs
	err := decode(args, &a)
	defer wipe(a.Lock)
	if err != nil || a.Item == "" {
		return refuse("bad arguments")
	}
	c, info, err := b.a.TOTP(a.Item, a.Field, a.Lock)
	defer wipe(c)
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{"code": string(c), "secondsLeft": info.SecondsLeft, "period": info.Period, "digits": info.Digits})
}

// saveFile writes a field's bytes to a file the person picks; the page
// never sees them.
func (b *Bridge) saveFile(args json.RawMessage) Reply {
	var a fieldArgs
	err := decode(args, &a)
	defer wipe(a.Lock)
	if err != nil || a.Item == "" || a.Field == "" {
		return refuse("bad arguments")
	}
	v, info, err := b.a.RevealField(a.Item, a.Field, a.Lock)
	defer wipe(v)
	if err != nil {
		return fail(err)
	}
	name := info.Field.FileName
	if name == "" {
		name = info.Item.Name
	}
	saved, err := b.h.SaveFile(name, v)
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{"saved": saved})
}

// attachFile has the person pick a file; its bytes stay in the host under
// a one-use token the page passes back in put.
func (b *Bridge) attachFile(args json.RawMessage) Reply {
	if !noArg(args) {
		return refuse("bad arguments")
	}
	tok, name, size, picked, err := b.h.OpenFile()
	if err != nil {
		return fail(err)
	}
	if !picked {
		return ok(map[string]any{"cancelled": true})
	}
	b.tokens[tok] = true
	return ok(map[string]any{"token": tok, "name": name, "size": size})
}

type fieldSpec struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Level    string `json:"level"`
	From     string `json:"from"`
	FileName string `json:"fileName"`
}

func (b *Bridge) put(args json.RawMessage) Reply {
	var a struct {
		ID           string            `json:"id"`
		Name         string            `json:"name"`
		Type         string            `json:"type"`
		Tags         *[]string         `json:"tags"`
		Policy       string            `json:"policy"`
		GraceMinutes int               `json:"graceMinutes"`
		Fields       *[]fieldSpec      `json:"fields"`
		Values       map[string]secret `json:"values"`
		Files        map[string]string `json:"files"`
		Lock         secret            `json:"lock"`
		NewLock      secret            `json:"newLock"`
	}
	err := decode(args, &a)
	values := map[string][]byte{}
	for k, v := range a.Values {
		values[k] = v
	}
	defer func() { wipe(a.Lock, a.NewLock); wipeMap(values) }()
	if err != nil || (a.ID == "" && (a.Name == "" || a.Type == "")) {
		return refuse("bad arguments")
	}
	for field, tok := range a.Files {
		if !b.tokens[tok] {
			return refuse("unknown or used file token")
		}
		if _, dup := values[field]; dup {
			return refuse("a field has both a value and a file")
		}
	}
	for field, tok := range a.Files {
		delete(b.tokens, tok)
		data, found := b.h.TakeFile(tok)
		if !found {
			return refuse("unknown or used file token")
		}
		values[field] = data
	}
	p := agent.PutArgs{ID: a.ID, Name: a.Name, Type: a.Type, Policy: a.Policy, GraceMinutes: a.GraceMinutes}
	if a.Tags != nil {
		p.Tags = append([]string{}, *a.Tags...)
	}
	if a.Fields != nil {
		p.Fields = []agent.FieldSpec{}
		for _, f := range *a.Fields {
			p.Fields = append(p.Fields, agent.FieldSpec{Name: f.Name, Kind: f.Kind, Level: f.Level, From: f.From, FileName: f.FileName})
		}
	}
	m, err := b.a.Put(p, values, a.Lock, a.NewLock)
	if err != nil {
		return fail(err)
	}
	return ok(m)
}

type lockArgs struct {
	Item    string   `json:"item"`
	Fields  []string `json:"fields"`
	Lock    secret   `json:"lock"`
	NewLock secret   `json:"newLock"`
}

func (b *Bridge) lockSet(args json.RawMessage) Reply {
	var a lockArgs
	err := decode(args, &a)
	defer wipe(a.Lock, a.NewLock)
	if err != nil || a.Item == "" || a.NewLock == nil || a.Lock != nil {
		return refuse("bad arguments")
	}
	return done(b.a.ItemLockSet(a.Item, a.Fields, a.NewLock))
}

func (b *Bridge) lockChange(args json.RawMessage) Reply {
	var a lockArgs
	err := decode(args, &a)
	defer wipe(a.Lock, a.NewLock)
	if err != nil || a.Item == "" || a.Lock == nil || a.NewLock == nil || a.Fields != nil {
		return refuse("bad arguments")
	}
	return done(b.a.ItemLockChange(a.Item, a.Lock, a.NewLock))
}

func (b *Bridge) lockRemove(args json.RawMessage) Reply {
	var a lockArgs
	err := decode(args, &a)
	defer wipe(a.Lock, a.NewLock)
	if err != nil || a.Item == "" || a.Lock == nil || a.NewLock != nil || a.Fields != nil {
		return refuse("bad arguments")
	}
	return done(b.a.ItemLockRemove(a.Item, a.Lock))
}

func (b *Bridge) appUnlock(args json.RawMessage) Reply {
	var a struct {
		Item string `json:"item"`
		On   *bool  `json:"on"`
	}
	if decode(args, &a) != nil || a.Item == "" || a.On == nil {
		return refuse("bad arguments")
	}
	return done(b.a.SetAppUnlock(a.Item, *a.On))
}

type unlockReqArgs struct {
	Request string `json:"request"`
	Lock    secret `json:"lock"`
}

// requestID reports whether id is an unlock request id: 32 lowercase hex
// characters (agent.UnlockRequest.ID).
func requestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (b *Bridge) unlockOnce(args json.RawMessage) Reply {
	var a unlockReqArgs
	err := decode(args, &a)
	defer wipe(a.Lock)
	if err != nil || !requestID(a.Request) || a.Lock == nil {
		return refuse("bad arguments")
	}
	return done(b.a.UnlockOnce(a.Request, a.Lock))
}

func (b *Bridge) unlockCancel(args json.RawMessage) Reply {
	var a unlockReqArgs
	err := decode(args, &a)
	defer wipe(a.Lock)
	if err != nil || !requestID(a.Request) || a.Lock != nil {
		return refuse("bad arguments")
	}
	return done(b.a.UnlockCancel(a.Request))
}

func (b *Bridge) delete(args json.RawMessage) Reply {
	var a itemArgs
	if decode(args, &a) != nil || a.Item == "" {
		return refuse("bad arguments")
	}
	return done(b.a.Delete(a.Item))
}

// maxHistory bounds history and audit-show requests.
const maxHistory = 1000

func (b *Bridge) history(args json.RawMessage) Reply {
	var a struct {
		Item  string `json:"item"`
		Since string `json:"since"`
		Limit int    `json:"limit"`
	}
	if decode(args, &a) != nil || a.Item == "" || a.Limit < 0 || a.Limit > maxHistory {
		return refuse("bad arguments")
	}
	var since time.Time
	if a.Since != "" {
		t, err := time.Parse(time.RFC3339, a.Since)
		if err != nil {
			return refuse("bad arguments")
		}
		since = t
	}
	h, err := b.a.ItemHistory(a.Item, since, a.Limit)
	if err != nil {
		return fail(err)
	}
	return ok(h)
}

func (b *Bridge) auditVerify(args json.RawMessage) Reply {
	if !noArg(args) {
		return refuse("bad arguments")
	}
	r, err := b.a.AuditVerify()
	if err != nil {
		return fail(err)
	}
	return ok(r)
}

func (b *Bridge) auditShow(args json.RawMessage) Reply {
	var a struct {
		Last int `json:"last"`
	}
	if decode(args, &a) != nil || a.Last < 1 || a.Last > maxHistory {
		return refuse("bad arguments")
	}
	evs, err := b.a.AuditShow(a.Last)
	if err != nil {
		return fail(err)
	}
	return ok(evs)
}

// backup writes a backup to a path the person picks in a native dialog
// (the page never names a path).
func (b *Bridge) backup(args json.RawMessage) Reply {
	if !noArg(args) {
		return refuse("bad arguments")
	}
	path, picked, err := b.h.ChooseBackupPath()
	if err != nil {
		return fail(err)
	}
	if !picked {
		return ok(map[string]any{"path": ""})
	}
	if err := b.a.Backup(path); err != nil {
		return fail(err)
	}
	return ok(map[string]any{"path": path})
}

func (b *Bridge) openURL(args json.RawMessage) Reply {
	var a struct {
		URL string `json:"url"`
	}
	if decode(args, &a) != nil {
		return refuse("bad arguments")
	}
	if !webURL(a.URL) {
		return refuse("only plain http and https links open")
	}
	return done(b.h.OpenURL(a.URL))
}

// capture changes screen-capture exclusion. Allowing capture is recorded
// in the audit log first (the agent) and refused if it cannot be; blocking
// it again is applied to the windows first and recorded as well as can be:
// the protection never waits on the log.
func (b *Bridge) capture(args json.RawMessage) Reply {
	var a struct {
		Excluded *bool `json:"excluded"`
	}
	if decode(args, &a) != nil || a.Excluded == nil {
		return refuse("bad arguments")
	}
	if *a.Excluded {
		err := b.h.SetCaptureExcluded(true)
		b.a.UICapture(true) // best effort: the windows are already protected
		return done(err)
	}
	if err := b.a.UICapture(false); err != nil {
		return fail(err)
	}
	return done(b.h.SetCaptureExcluded(false))
}

func done(err error) Reply {
	if err != nil {
		return fail(err)
	}
	return ok(nil)
}

// webURL reports whether u is a plain http or https URL safe to hand to
// the system browser: a host name or address of letters, digits, dots,
// hyphens and an optional port; no user info; and a path, query and
// fragment of printable ASCII without quotes, spaces, backslashes or angle
// brackets. (No net/url: the app imports no net package; desktop spec §6.)
func webURL(u string) bool {
	rest, ok := strings.CutPrefix(u, "https://")
	if !ok {
		if rest, ok = strings.CutPrefix(u, "http://"); !ok {
			return false
		}
	}
	if len(u) > 2048 {
		return false
	}
	host, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host, tail = rest[:i], rest[i:]
	}
	if name, port, hasPort := strings.Cut(host, ":"); hasPort {
		if port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
			return false
		}
		host = name
	}
	if host == "" || host[0] == '.' || host[0] == '-' {
		return false
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	for _, c := range tail {
		if c <= ' ' || c >= 0x7f || strings.ContainsRune("\"'<>`\\^{|}", c) {
			return false
		}
	}
	return true
}
