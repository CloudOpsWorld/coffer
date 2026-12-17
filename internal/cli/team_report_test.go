package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"coffer/internal/agent"
)

// TestTeamReportFiles (Task 11): team report resolves --item, asks the
// agent, writes the report to a new owner-only file and prints its
// count; an existing file is refused before any report is made, a failed
// report leaves no file; team report verify sends the file and prints
// one line per record, the pages the server signed, and the alerts
// (proven) and gaps (the server's word) apart.
func TestTeamReportFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "db.report")
	id := strings.Repeat("ab", 16)
	f := newFakeTeam()
	f.data["team-list"] = []agent.TeamItemInfo{{ID: id, Scope: "ops", Name: "db"}}
	f.data["team-report"] = []byte("SIGNED\x00REPORT")
	rc, out, errOut := teamRun(t, f, false, "report", "--item", "ops/db", "--since", "30d", "--out", p)
	if rc != ExitOK {
		t.Fatalf("exit %d: %s", rc, errOut)
	}
	if !strings.Contains(out, "0 records, head size 0, signed by you") { // not a real report: agent.ReportCounts is tested in agent
		t.Fatalf("out %q", out)
	}
	c, ok := f.last("team-report")
	if !ok || c.args["by"] != "item" || c.args["ref"] != id || c.args["since"] != "2592000" {
		t.Fatalf("call %+v", c)
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "SIGNED\x00REPORT" {
		t.Fatalf("file %q %v", b, err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	// An existing file: refused before the report.
	f = newFakeTeam()
	f.data["team-report"] = []byte("x")
	if rc, _, _ = teamRun(t, f, false, "report", "--member", "carol", "--out", p); rc == ExitOK {
		t.Fatal("overwrote a file")
	}
	if _, ok := f.last("team-report"); ok {
		t.Fatal("a report was made for an existing file")
	}
	// A refused report leaves no file.
	f = newFakeTeam()
	f.errs["team-report"] = agent.ErrDenied
	q := filepath.Join(dir, "refused.report")
	if rc, _, _ = teamRun(t, f, false, "report", "--scope", "ops", "--out", q); rc == ExitOK {
		t.Fatal("a refused report succeeded")
	}
	if _, err := os.Stat(q); !os.IsNotExist(err) {
		t.Fatalf("file left: %v", err)
	}
	// Usage: one of --item, --member, --scope; --out.
	for _, a := range [][]string{{"report", "--out", q}, {"report", "--scope", "ops"}, {"report", "--scope", "ops", "--member", "x", "--out", q},
		{"report", "--scope", "ops", "--since", "soon", "--out", q}} {
		f = newFakeTeam()
		if rc, _, _ = teamRun(t, f, false, a...); rc == ExitOK || len(f.calls) != 0 {
			t.Fatalf("%v: exit %d, ops %v", a, rc, f.ops())
		}
	}
	// A file larger than the agent takes is refused before it is sent.
	big := filepath.Join(dir, "big.report")
	os.WriteFile(big, make([]byte, agent.MaxReportSize+1), 0o600)
	f = newFakeTeam()
	if rc, _, errOut = teamRun(t, f, false, "report", "verify", big); rc == ExitOK || len(f.calls) != 0 || !strings.Contains(errOut, "--since") {
		t.Fatalf("big: exit %d, ops %v: %s", rc, f.ops(), errOut)
	}
	// verify: the file's bytes to the agent, a line per record.
	f = newFakeTeam()
	now := time.Now().Unix()
	f.data["team-report-verify"] = agent.ReportInfo{Signer: "alice", SignerID: "aa", Made: now, LogSize: 42, ChainSize: 9,
		Records: []agent.ReportLine{
			{Index: 1, Time: now, Kind: "version", Actor: "alice", Scope: "ops", Item: "db", ItemID: id, V: 1},
			{Index: 4, Time: now, Kind: "grant", Actor: "server", Subject: "carol", Scope: "ops", Item: "db", ItemID: id, V: 1, Grant: "cd"},
			{Index: 5, Time: now, Kind: "release", Actor: "car\x1bol", Scope: "ops", ItemID: id, V: 1, Grant: "cd"},
		},
		Pages:  2,
		Capped: []agent.ReportCapped{{Member: "mal\x1blory", V: 1, K: 40, Index: 6}},
		Alerts: []agent.ReportAlert{{Batch: 7, Gap: "lost"}, {Batch: 8, Time: now, Rule: "late-use", Subject: "carol"}}}
	rc, out, errOut = teamRun(t, f, false, "report", "verify", p)
	if rc != ExitOK {
		t.Fatalf("verify: exit %d: %s", rc, errOut)
	}
	c, _ = f.last("team-report-verify")
	if c.secret != "SIGNED\x00REPORT" {
		t.Fatalf("sent %q", c.secret)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !strings.Contains(lines[0], "signed by alice") || !strings.Contains(lines[0], "3 records") || !strings.Contains(lines[0], "completeness not proven") ||
		!strings.Contains(lines[0], "on 2 pages each signed by the server") {
		t.Fatalf("header %q", lines[0])
	}
	var recs []string
	for _, l := range lines {
		for _, k := range []string{" version ", " grant ", " release "} {
			if strings.Contains(l, k) {
				recs = append(recs, l)
			}
		}
	}
	if len(recs) != 3 || !strings.Contains(recs[1], "server -> carol") || !strings.Contains(recs[1], "cd") || strings.Contains(out, "\x1b") {
		t.Fatalf("records %q", out)
	}
	if !strings.Contains(out, "batch 7: lost") || !strings.Contains(out, "each proven in its batch's chain record") ||
		!strings.Contains(out, "the server's word") || !strings.Contains(out, "late-use") {
		t.Fatalf("alerts %q", out)
	}
	// A capped row (T12-5): the member's events past the per-version caps.
	if !strings.Contains(out, "Past the per-version caps") || !strings.Contains(out, "mal?lory v1: 40 further events, in the by-member report (first: chain record 6)") {
		t.Fatalf("capped rows %q", out)
	}
}
