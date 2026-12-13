package agent

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/totp"
	"coffer/internal/vault"
)

const totpSeed = "JBSWY3DPEHPK3PXP" // 10 bytes, stored as typed

// totpNow is the clock of the TOTP tests: 59 s after the epoch, 1 s left.
func totpAt59(s *Server) { s.totpNow = func() time.Time { return time.Unix(59, 0) } }

func wantCode(t *testing.T) string {
	t.Helper()
	k, err := totp.Parse([]byte(totpSeed))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := k.Code(time.Unix(59, 0))
	return c
}

// putLogin stores login "mail" with a plain username and a totp field of
// the given level.
func putTOTPLogin(t *testing.T, c *Client, level vault.Level, lock []byte) {
	t.Helper()
	_, err := c.Put(PutArgs{Name: "mail", Type: "login", Fields: []FieldSpec{
		fs("username", vault.KindText, vault.LevelPlain), fs("password", vault.KindPassword, vault.LevelSecret),
		fs("totp", vault.KindTOTP, level)}},
		map[string][]byte{"username": []byte("alice"), "password": []byte("pw"), "totp": []byte(totpSeed)}, nil, lock)
	if err != nil {
		t.Fatal(err)
	}
}

func TestTOTPOpSeedNeverLeaves(t *testing.T) {
	p := &switchPresence{}
	e := newEnv(t, p, 0, totpAt59)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	putTOTPLogin(t, c, vault.LevelSecret, nil)
	mark, prompts := len(e.events(t)), len(p.prompts)

	// The raw response line, not the decoded one.
	if err := writeRequest(c.conn, Request{Op: "totp", Args: map[string]string{"name": "mail"}}); err != nil {
		t.Fatal(err)
	}
	line, err := c.lr.readLine()
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil || !resp.OK {
		t.Fatalf("response %s: %v", line, err)
	}
	code := string(resp.Secret)
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" || code != wantCode(t) {
		t.Fatalf("code %q, want %q", code, wantCode(t))
	}
	var info TOTPInfo
	if err := json.Unmarshal(resp.Data, &info); err != nil || info != (TOTPInfo{SecondsLeft: 1, Digits: 6, Period: 30}) {
		t.Fatalf("info %+v, %v", info, err)
	}
	if len(p.prompts) != prompts+1 || p.prompts[prompts].Reason != "show TOTP code" {
		t.Fatalf("prompts %+v", p.prompts[prompts:])
	}
	evs := e.events(t)[mark:]
	if len(evs) != 1 || evs[0].Kind != audit.KindReveal || evs[0].Action != audit.ActionTOTP || evs[0].Decision != "allow" || evs[0].Field != "totp" {
		t.Fatalf("audit: %+v", evs)
	}

	raw, _ := base32.StdEncoding.DecodeString(totpSeed)
	logb, err := os.ReadFile(e.logPath)
	if err != nil {
		t.Fatal(err)
	}
	for what, needle := range map[string]string{"base32 seed": totpSeed, "seed bytes b64": base64.StdEncoding.EncodeToString(raw),
		"seed bytes b64url": base64.RawURLEncoding.EncodeToString(raw), "seed bytes": string(raw)} {
		if bytes.Contains(line, []byte(needle)) || bytes.Contains(logb, []byte(needle)) {
			t.Errorf("%s appears in the response or the audit log", what)
		}
	}
	// The code travels only in Secret; the audit log has none of it.
	if bytes.Contains(logb, []byte(code)) || bytes.Contains(resp.Data, []byte(code)) {
		t.Error("the code appears in the audit log or Data")
	}
	if !bytes.Contains(line, []byte(base64.StdEncoding.EncodeToString([]byte(code)))) {
		t.Error("positive control: the code is not in the raw line's secret")
	}

	// The client method; an empty field means the first totp field.
	got, ci, err := c.TOTP("mail", "", nil)
	if err != nil || string(got) != code || ci.Digits != 6 {
		t.Fatalf("Client.TOTP = %q %+v %v", got, ci, err)
	}
}

func TestTOTPRefusedBeforePrompt(t *testing.T) {
	p := &countingPresence{}
	le := newLockEnv(t, p)
	putTOTPLogin(t, le.c, vault.LevelSecret, nil)
	now := time.Now()
	le.srv.mu.Lock()
	le.srv.refusalClock = func() time.Time { now = now.Add(time.Hour); return now } // no rate limiting
	le.srv.mu.Unlock()
	n, mark := p.count(), len(le.events(t))
	for name, tc := range map[string]struct {
		item, field string
		want        error
	}{
		"no item":        {"ghost", "", ErrNotFound},
		"no field":       {"mail", "nope", ErrNotFound},
		"not totp":       {"mail", "password", ErrBadRequest},
		"plain not totp": {"mail", "username", ErrBadRequest},
		"no totp field":  {"github", "", ErrNotFound},
	} {
		if v, _, err := le.c.TOTP(tc.item, tc.field, nil); !errors.Is(err, tc.want) || v != nil {
			t.Errorf("%s: %q %v", name, v, err)
		}
	}
	if p.count() != n {
		t.Fatalf("%d prompts for refusals", p.count()-n)
	}
	for _, e := range le.since(t, mark) {
		if e.Kind != audit.KindDenied || e.Action != audit.ActionTOTP {
			t.Errorf("refusal entry: %+v", e)
		}
	}
	if es := le.since(t, mark); len(es) != 5 {
		t.Fatalf("%d refusal entries, want 5: %+v", len(es), es)
	}
}

func TestTOTPLockedNeedsPassword(t *testing.T) {
	p := &switchPresence{}
	le := newLockEnv(t, p)
	le.srv.totpNow = func() time.Time { return time.Unix(59, 0) }
	putTOTPLogin(t, le.c, vault.LevelLocked, lockPW)
	prompts, d, mark := len(p.prompts), le.h.count(), len(le.events(t))

	if _, _, err := le.c.TOTP("mail", "totp", nil); !errors.Is(err, ErrLockPasswordRequired) {
		t.Fatalf("no password: %v", err)
	}
	if len(p.prompts) != prompts || le.h.count() != d {
		t.Fatal("a missing lock password prompted or derived")
	}
	if es := le.since(t, mark); len(es) != 1 || es[0].Kind != audit.KindDenied || es[0].Action != audit.ActionTOTP || es[0].Field != "totp" {
		t.Fatalf("refusal: %+v", es)
	}

	mark = len(le.events(t))
	if _, _, err := le.c.TOTP("mail", "totp", wrongPW); !errors.Is(err, ErrWrongLockPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	if len(p.prompts) != prompts+1 || !strings.HasPrefix(p.prompts[prompts].Reason, "LOCKED ") {
		t.Fatalf("prompts: %+v", p.prompts[prompts:])
	}

	le.h.advance(2 * time.Second) // past the backoff
	// A second use prompts again (a locked field is never graced) and works.
	mark = len(le.events(t))
	code, info, err := le.c.TOTP("mail", "", lockPW)
	if err != nil || string(code) != wantCode(t) || info.SecondsLeft != 1 {
		t.Fatalf("right password: %q %+v %v", code, info, err)
	}
	evs := le.since(t, mark)
	wantEntries(t, evs, [3]string{audit.KindReveal, audit.ActionTOTP, "presence-approved"}, [3]string{audit.KindReveal, audit.ActionTOTP, "allow"})
	for _, e := range evs {
		if e.Field != "totp" {
			t.Errorf("entry field %q", e.Field)
		}
	}
	if _, _, err := le.c.TOTP("mail", "totp", lockPW); err != nil || len(p.prompts) != prompts+3 {
		t.Fatalf("second use: %v, %d prompts", err, len(p.prompts)-prompts)
	}
}

func TestTOTPDeniedIsAudited(t *testing.T) {
	p := &switchPresence{}
	e := newEnv(t, p, 0, totpAt59)
	c := e.client(t)
	if _, err := c.Unlock(pass); err != nil {
		t.Fatal(err)
	}
	putTOTPLogin(t, c, vault.LevelSecret, nil)
	p.deny = true
	mark := len(e.events(t))
	if v, _, err := c.TOTP("mail", "totp", nil); !errors.Is(err, ErrDenied) || v != nil {
		t.Fatalf("denied: %q %v", v, err)
	}
	es := e.events(t)[mark:]
	if len(es) != 1 || es[0].Kind != audit.KindDenied || es[0].Action != audit.ActionTOTP || es[0].Field != "totp" || es[0].Decision != "denied" {
		t.Fatalf("entries: %+v", es)
	}
}

func TestPutRejectsBadTOTPSeed(t *testing.T) {
	_, c := unlockedEnv(t, &countingPresence{})
	for _, bad := range []string{"not base32 !!", "otpauth://hotp/x?secret=" + totpSeed, "otpauth://totp/x?secret=" + totpSeed + "&digits=7", "JBSWY3DP"} {
		_, err := c.Put(PutArgs{Name: "bad", Type: "custom", Fields: []FieldSpec{fs("seed", vault.KindTOTP, vault.LevelSecret)}},
			map[string][]byte{"seed": []byte(bad)}, nil, nil)
		if !errors.Is(err, ErrBadRequest) {
			t.Errorf("%q: %v", bad, err)
		} else if strings.Contains(err.Error(), totpSeed) {
			t.Errorf("error echoes the seed: %v", err)
		}
	}
	if _, err := c.Show("bad"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("item was stored: %v", err)
	}
}
