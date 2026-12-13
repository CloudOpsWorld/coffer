package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"coffer/internal/audit"
)

// history prints the agent's records as a table, its gap markers and the
// Unverified label verbatim.
func TestHistoryOutputShowsGaps(t *testing.T) {
	h := newHarness(t)
	h.initUnlocked()
	h.addToken("gh", "tok-123")
	h.mustRun("get", "gh")
	h.mustRun("history", "gh")
	out := h.out.String()
	if !regexp.MustCompile(`(?m)^TIME\s+SOURCE\s+KIND\s+ACTION\s+FIELD\s+REQUESTER\s+DECISION\s*$`).MatchString(out) ||
		!regexp.MustCompile(`(?m)\saudit\.log\s+reveal\s+reveal\s+token\s+\S.*\sallow\s*$`).MatchString(out) ||
		!regexp.MustCompile(`(?m)\saudit\.log\s+put\s+put\s`).MatchString(out) {
		t.Fatalf("history:\n%s", out)
	}
	if strings.Contains(out, "tok-123") {
		t.Fatal("history printed a secret")
	}
	if code := h.run("history", "gh", "--since", "bogus"); code != ExitUsage {
		t.Fatalf("--since bogus: exit %d", code)
	}
	h.mustRun("history", "gh", "--since", "1h", "--limit", "1")
	if n := strings.Count(h.out.String(), "audit.log"); n != 1 {
		t.Fatalf("--limit 1 printed %d events:\n%s", n, h.out.String())
	}

	// Gap markers and unverified events, as the agent sends them.
	gap := "log started fresh at a restore from backup; history between the backup and the restore is in the log of the machine the backup came from"
	when := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	hist := audit.History{ItemID: "x", Records: []audit.Record{
		{Source: "audit.log", Gap: gap, Time: when},
		{Source: "audit.log", Time: when, Event: &audit.Event{Kind: "reveal", Action: "copy", Field: "password",
			Requester: "/usr/bin/coffer", Decision: "allow"}},
		{Source: "audit.log", Gap: "2 of this item's entries after seq 9 are not sealed by the log key and cannot be verified", Time: when},
		{Source: "audit.log", Time: when, Event: &audit.Event{Kind: "reveal", Action: "reveal", Field: "password",
			Requester: "/usr/bin/coffer", Decision: "allow"}, Unverified: true},
	}, Truncated: true}
	var b bytes.Buffer
	if err := printHistory(&b, hist); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	at := when.Local().Format(time.RFC3339)
	if !strings.Contains(got, "---- gap: "+gap+" (source audit.log, at "+at+")\n") ||
		!strings.Contains(got, "---- gap: 2 of this item's entries after seq 9 are not sealed by the log key and cannot be verified (source audit.log, at "+at+")\n") {
		t.Fatalf("gap markers not verbatim with their source and time:\n%s", got)
	}
	// A marker without a time (e.g. an unanchored side log) names its source.
	b.Reset()
	if err := printHistory(&b, audit.History{Records: []audit.Record{{Source: "audit.log.tampered-1", Gap: "side log is not anchored"}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "---- gap: side log is not anchored (source audit.log.tampered-1)\n") {
		t.Fatalf("timeless gap:\n%s", b.String())
	}
	lines := strings.Split(strings.TrimSpace(got), "\n")
	var unver []string
	for _, l := range lines {
		if strings.Contains(l, "UNVERIFIED") {
			unver = append(unver, l)
		}
	}
	if len(unver) != 1 || !strings.Contains(unver[0], "reveal") {
		t.Fatalf("Unverified label on %q:\n%s", unver, got)
	}
	if !strings.Contains(got, "older entries") {
		t.Fatalf("truncation not shown:\n%s", got)
	}
}

func TestHistoryHelpNamesTruncation(t *testing.T) {
	h := newHarness(t)
	h.mustRun("help")
	if !strings.Contains(h.out.String(), "after the last sealed entry can be truncated while the agent is stopped") {
		t.Fatalf("help:\n%s", h.out.String())
	}
}

// FR-10 (ledger T10): --limit accepts 0 (the default), and the usage
// error says so.
func TestHistoryLimitUsage(t *testing.T) {
	h := newHarness(t)
	for _, bad := range []string{"-1", "1001"} {
		h.errb.Reset()
		if code := h.run("history", "gh", "--limit", bad); code != ExitUsage {
			t.Fatalf("--limit %s: exit %d", bad, code)
		}
		if !strings.Contains(h.errb.String(), "--limit must be 0..1000 (0: the default, 100)") {
			t.Fatalf("--limit %s: %q", bad, h.errb.String())
		}
	}
}
