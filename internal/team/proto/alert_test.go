package proto

import (
	"maps"
	"slices"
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
		"rule 13":           func(a *Alert) { a.Rule = RuleLast + 1 },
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
		"stuck-tier", "witness-alarm", "decoy", "bad-wrap", "setting-changed", "alert-batch-lost"}
	for r := RuleRequestBurst; r <= RuleLast; r++ {
		if got := RuleName(r); got != want[r] {
			t.Errorf("rule %d: %q, want %q", r, got, want[r])
		}
	}
	if got := RuleName(13); got != "rule 13" {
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
// size and a full batch of them with every rule's overflow fits
// MaxBodyAlertBatch; batches decode to themselves; a count past the slots,
// a bad alert, an unknown, repeated or unsorted overflow rule, a zero
// count and trailing bytes are refused; Marshal panics past the slots.
// An AlertBatchRecord is always AlertBatchRecordSize bytes.
func TestAlertBatch(t *testing.T) {
	if n := len(largestAlert().Marshal()); n != MaxAlertSize {
		t.Fatalf("the largest alert is %d bytes, MaxAlertSize %d", n, MaxAlertSize)
	}
	full := make([]Alert, MaxBatchAlerts)
	for i := range full {
		full[i] = largestAlert()
		full[i].Count = uint32(i)
	}
	all := map[uint8]uint32{}
	for r := RuleRequestBurst; r <= RuleLast; r++ {
		all[r] = uint32(r) * 1000
	}
	// The most exclusions: AlertBatchSlots alerts, MaxBadSigners each.
	fullEx := make([][][32]byte, MaxBatchAlerts)
	for i := range AlertBatchSlots {
		for j := range MaxBadSigners {
			fullEx[MaxBatchDecoys+i] = append(fullEx[MaxBatchDecoys+i], [32]byte{byte(i + 1), byte(j + 1)})
		}
	}
	someEx := [][][32]byte{nil, {{1}, {2}}}
	for _, b := range []AlertBatch{{}, {High: 7, Carried: 2, Log: 4, Alerts: []Alert{testAlert(), {Rule: RuleDecoy}}, Overflow: map[uint8]uint32{2: 3}, Seed: [32]byte{1, 2}},
		{High: 7, Alerts: []Alert{testAlert(), testAlert()}, Exclude: someEx, Seed: [32]byte{31: 9}},
		{High: 9, Carried: 1 << 20, Alerts: full, Overflow: all, Exclude: fullEx}} {
		enc := b.Marshal()
		if len(enc) > MaxBodyAlertBatch {
			t.Fatalf("%d bytes > MaxBodyAlertBatch %d", len(enc), MaxBodyAlertBatch)
		}
		got, err := UnmarshalAlertBatch(enc)
		if err != nil || got.High != b.High || got.Carried != b.Carried || got.Log != b.Log || len(got.Alerts) != len(b.Alerts) || !maps.Equal(got.Overflow, b.Overflow) || got.Seed != b.Seed {
			t.Fatalf("round trip: %+v %v", got, err)
		}
		for i := range b.Alerts {
			if got.Alerts[i] != b.Alerts[i] {
				t.Fatalf("alert %d: %+v", i, got.Alerts[i])
			}
			var want, have [][32]byte
			if b.Exclude != nil {
				want = b.Exclude[i]
			}
			if got.Exclude != nil {
				have = got.Exclude[i]
			}
			if !slices.Equal(want, have) {
				t.Fatalf("alert %d's exclusions: %x, want %x", i, have, want)
			}
		}
	}
	if len((AlertBatch{High: 9, Carried: 1 << 20, Alerts: full, Overflow: all, Exclude: fullEx}).Marshal()) != MaxBodyAlertBatch {
		t.Fatal("MaxBodyAlertBatch is not the largest batch")
	}
	exGood := AlertBatch{Alerts: []Alert{testAlert(), testAlert()}, Exclude: [][][32]byte{{{1}}, {{2}}}}.Marshal()
	exEnd := len(exGood) - 32 // ... ‖ U8 2 ‖ U16 0 ‖ U8 1 ‖ id ‖ U16 1 ‖ U8 1 ‖ id ‖ seed
	for name, mk := range map[string]func() []byte{
		"exclusions unsorted": func() []byte { b := append([]byte{}, exGood...); b[exEnd-34] = 0; return b },
		"no ids":              func() []byte { b := append([]byte{}, exGood...); b[exEnd-33] = 0; return b },
		"zero id":             func() []byte { b := append([]byte{}, exGood...); b[exEnd-32] = 0; return b },
		"index past":          func() []byte { b := append([]byte{}, exGood...); b[exEnd-34] = 2; return b },
		"too many ids": func() []byte {
			b := append([]byte{}, exGood...)
			b[exEnd-33] = MaxBadSigners + 1
			return b
		},
	} {
		if _, err := UnmarshalAlertBatch(mk()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	good := AlertBatch{High: 1, Alerts: []Alert{testAlert()}, Overflow: map[uint8]uint32{2: 1, 4: 1}}.Marshal()
	end := len(good) - 1 - 32 // the overflow ends before the (empty) exclusions and the seed
	for name, mk := range map[string]func() []byte{
		"count past": func() []byte {
			b := append([]byte{}, good...)
			b[20], b[21] = byte((MaxBatchAlerts+1)>>8), byte((MaxBatchAlerts+1)&0xff)
			return b
		},
		"count 2":        func() []byte { b := append([]byte{}, good...); b[21] = 2; return b },
		"bad alert":      func() []byte { b := append([]byte{}, good...); b[22+4+16] = 0; return b },
		"rule 0":         func() []byte { b := append([]byte{}, good...); b[end-10] = 0; return b },
		"unsorted rules": func() []byte { b := append([]byte{}, good...); b[end-5] = 1; return b },
		"repeated rule":  func() []byte { b := append([]byte{}, good...); b[end-5] = 2; return b },
		"zero count":     func() []byte { b := append([]byte{}, good...); b[end-1] = 0; return b },
		"trailing":       func() []byte { return append(append([]byte{}, good...), 0) },
		"truncated":      func() []byte { return good[:end] },
		"over the bound": func() []byte { return make([]byte, MaxBodyAlertBatch+1) },
	} {
		if _, err := UnmarshalAlertBatch(mk()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	r := AlertBatchRecord{High: 5, Digest: [32]byte{9}}
	if b := r.Marshal(); len(b) != AlertBatchRecordSize {
		t.Fatalf("record %d bytes", len(b))
	} else if got, err := UnmarshalAlertBatchRecord(b); err != nil || got != r {
		t.Fatalf("record round trip %+v %v", got, err)
	}
	if _, err := UnmarshalAlertBatchRecord(append(r.Marshal(), 0)); err == nil {
		t.Error("a long record accepted")
	}
	defer func() {
		if recover() == nil {
			t.Error("a batch past its slots encoded")
		}
	}()
	AlertBatch{Alerts: make([]Alert, MaxBatchAlerts+1)}.Marshal()
}
