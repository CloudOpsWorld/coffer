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

// largestAlert is an alert with every text at its cap.
func largestAlert() Alert {
	a := testAlert()
	a.Scope = strings.Repeat("o", 128)
	a.Source, a.Note = strings.Repeat("s", MaxAlertSource), strings.Repeat("n", MaxAlertNote)
	return a
}

// TestAlertBatch (P6-8 as amended): MaxAlertSize is the largest alert's
// size; an empty, a part-full and a full batch are each AlertBatchSize
// bytes and decode to themselves; a wrong size, an alert count past the
// slots or not matching the used slots, non-zero padding, a bad alert and
// a slot over MaxAlertSize are refused; Marshal panics past the slots.
func TestAlertBatch(t *testing.T) {
	if n := len(largestAlert().Marshal()); n != MaxAlertSize {
		t.Fatalf("the largest alert is %d bytes, MaxAlertSize %d", n, MaxAlertSize)
	}
	full := make([]Alert, AlertBatchSlots)
	for i := range full {
		full[i] = largestAlert()
		full[i].Count = uint32(i)
	}
	for _, b := range []AlertBatch{{}, {High: 7, Carried: 2, Alerts: []Alert{testAlert(), {Rule: RuleDecoy}}}, {High: 9, Carried: 1 << 20, Alerts: full}} {
		enc := b.Marshal()
		if len(enc) != AlertBatchSize {
			t.Fatalf("%d alerts: %d bytes, want %d", len(b.Alerts), len(enc), AlertBatchSize)
		}
		got, err := UnmarshalAlertBatch(enc)
		if err != nil || got.High != b.High || got.Carried != b.Carried || len(got.Alerts) != len(b.Alerts) {
			t.Fatalf("round trip: %+v %v", got, err)
		}
		for i := range b.Alerts {
			if got.Alerts[i] != b.Alerts[i] {
				t.Fatalf("alert %d: %+v", i, got.Alerts[i])
			}
		}
	}
	good := AlertBatch{High: 1, Alerts: []Alert{testAlert()}}.Marshal()
	slot := func(i int) int { return 8 + 4 + 1 + i*(2+MaxAlertSize) }
	for name, mk := range map[string]func() []byte{
		"short":          func() []byte { return good[:len(good)-1] },
		"long":           func() []byte { return append(good, 0) },
		"count 9":        func() []byte { b := append([]byte{}, good...); b[12] = AlertBatchSlots + 1; return b },
		"count 2":        func() []byte { b := append([]byte{}, good...); b[12] = 2; return b },
		"count 0":        func() []byte { b := append([]byte{}, good...); b[12] = 0; return b },
		"padding":        func() []byte { b := append([]byte{}, good...); b[slot(1)-1] = 1; return b },
		"unused slot":    func() []byte { b := append([]byte{}, good...); b[slot(2)+5] = 1; return b },
		"bad alert":      func() []byte { b := append([]byte{}, good...); b[slot(0)+2+16] = 0; return b },
		"slot too large": func() []byte { b := append([]byte{}, good...); b[slot(0)], b[slot(0)+1] = 0xff, 0xff; return b },
	} {
		if _, err := UnmarshalAlertBatch(mk()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	defer func() {
		if recover() == nil {
			t.Error("a batch past its slots encoded")
		}
	}()
	AlertBatch{Alerts: make([]Alert, AlertBatchSlots+1)}.Marshal()
}
