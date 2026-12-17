package proto

import (
	"strings"
	"testing"
)

func testAlert() Alert {
	return Alert{TeamID: [16]byte{1}, Rule: RuleRequestBurst, Time: 1_800_000_000, Scope: "ops", Subject: [32]byte{2}, Item: [16]byte{3},
		Grant: [16]byte{4}, Group: [16]byte{5}, Source: "192.0.2.7", Count: 9, Suppressed: 8, Dropped: 7, Note: "10 requests in 5 minutes", Chain: 6}
}

// TestAlertRoundTrip: an alert decodes to itself; a source over 64 bytes,
// a note over 256 bytes, a control character in the note, an unknown rule,
// a body over MaxBodyAlert and trailing bytes are refused.
func TestAlertRoundTrip(t *testing.T) {
	a := testAlert()
	got, err := UnmarshalAlert(a.Marshal())
	if err != nil || got != a {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	a.Scope, a.Source, a.Note = "", "", ""
	if got, err := UnmarshalAlert(a.Marshal()); err != nil || got != a {
		t.Fatalf("empty texts: %+v %v", got, err)
	}
	for name, change := range map[string]func(*Alert){
		"65-byte source":    func(a *Alert) { a.Source = strings.Repeat("s", MaxAlertSource+1) },
		"257-byte note":     func(a *Alert) { a.Note = strings.Repeat("n", MaxAlertNote+1) },
		"control character": func(a *Alert) { a.Note = "line one\nline two" },
		"bidi override":     func(a *Alert) { a.Note = "x\u202ey" },
		"padded note":       func(a *Alert) { a.Note = " x" },
		"long scope":        func(a *Alert) { a.Scope = strings.Repeat("o", 129) },
		"rule 0":            func(a *Alert) { a.Rule = 0 },
		"rule 12":           func(a *Alert) { a.Rule = RuleSettingChanged + 1 },
	} {
		b := testAlert()
		change(&b)
		if _, err := UnmarshalAlert(b.Marshal()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := UnmarshalAlert(append(testAlert().Marshal(), 0)); err == nil {
		t.Error("trailing byte accepted")
	}
	b := testAlert()
	b.Source, b.Note = strings.Repeat("s", MaxAlertSource), strings.Repeat("n", MaxAlertNote)
	b.Scope = strings.Repeat("o", 128)
	if n := len(b.Marshal()); n > MaxBodyAlert {
		t.Fatalf("largest alert %d bytes > MaxBodyAlert", n)
	}
	if _, err := UnmarshalAlert(b.Marshal()); err != nil {
		t.Fatalf("largest alert: %v", err)
	}
	if _, err := UnmarshalAlert(make([]byte, MaxBodyAlert+1)); err == nil {
		t.Error("an over-long body accepted")
	}
}

// TestRuleNames: every rule id has the pinned name (P6-21).
func TestRuleNames(t *testing.T) {
	want := []string{"", "request-burst", "off-hours", "late-use", "after-denial", "refused-connections", "top-use",
		"stuck-tier", "witness-alarm", "decoy", "bad-wrap", "setting-changed"}
	for r := RuleRequestBurst; r <= RuleSettingChanged; r++ {
		if got := RuleName(r); got != want[r] {
			t.Errorf("rule %d: %q, want %q", r, got, want[r])
		}
	}
	if got := RuleName(12); got != "rule 12" {
		t.Errorf("unknown rule: %q", got)
	}
	if !CriticalMail(MailAlert) || MailAlert != 8 || DomainAlert != "team/alert" {
		t.Error("MailAlert pins")
	}
}
