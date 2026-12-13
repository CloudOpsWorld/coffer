package vault

import (
	"net/mail"
	"net/url"
	"testing"
)

// FR-9 (ledger T1): validating a url, email or date value makes no copy
// of it in a Go string (it may be a secret or locked custom field, and a
// string cannot be wiped). Date is checked by hand: no allocation at all,
// also for an invalid value (time.Parse clones the value into its error).
// For url and email, ValidateValue allocates no more than the parser does
// on a string it is handed: no string(v) copy of its own.
func TestValidateValueMakesNoStringCopy(t *testing.T) {
	for _, s := range []string{"2026-02-28", "2024-02-29", "2026-02-30", "2026-13-01", "20260228xx"} {
		v := []byte(s)
		// The refusal's error is the one allocation an invalid value costs.
		want := 0.0
		if ValidateValue(KindDate, v, "") != nil {
			want = 1
		}
		if n := testing.AllocsPerRun(50, func() { _ = ValidateValue(KindDate, v, "") }); n != want {
			t.Errorf("date %q: %v allocations, want %v", s, n, want)
		}
	}
	u := "https://host.example/path?q=1"
	uv := []byte(u)
	want := testing.AllocsPerRun(50, func() { _, _ = url.Parse(u) })
	if got := testing.AllocsPerRun(50, func() { _ = ValidateValue(KindURL, uv, "") }); got > want {
		t.Errorf("url: %v allocations, the parser alone %v", got, want)
	}
	m := "first.last@host.example"
	mv := []byte(m)
	want = testing.AllocsPerRun(50, func() { _, _ = mail.ParseAddress(m) })
	if got := testing.AllocsPerRun(50, func() { _ = ValidateValue(KindEmail, mv, "") }); got > want {
		t.Errorf("email: %v allocations, the parser alone %v", got, want)
	}
}

// The hand-written date check accepts exactly the calendar dates.
func TestValidDate(t *testing.T) {
	for s, ok := range map[string]bool{
		"2026-02-28": true, "2024-02-29": true, "2000-02-29": true, "1900-02-29": false, "2026-02-29": false,
		"2026-04-31": false, "2026-12-31": true, "2026-00-10": false, "2026-01-00": false, "2026-1-01": false,
		"2026/01/01": false, "0000-01-01": true, "2026-01-32": false, "+026-01-01": false, "2026-01-01 ": false,
	} {
		if got := ValidateValue(KindDate, []byte(s), "") == nil; got != ok {
			t.Errorf("date %q: valid %v, want %v", s, got, ok)
		}
	}
}
