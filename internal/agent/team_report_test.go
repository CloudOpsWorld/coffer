package agent

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coffer/internal/audit"
	"coffer/internal/hw"
	"coffer/internal/team/chain"
	"coffer/internal/team/client"
)

// countConn counts the frames written on it.
type countConn struct {
	client.Conn
	n *atomic.Int64
}

func (c *countConn) WriteFrame(typ uint16, b []byte) error {
	c.n.Add(1)
	return c.Conn.WriteFrame(typ, b)
}

// TestAgentReportNonAdminRefused (Task 11, F25): carol, a plain member,
// asking for a report is refused as not an admin before anything is sent
// to the server; bad arguments are refused too.
func TestAgentReportNonAdminRefused(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	var frames atomic.Int64
	w.admit("carol", func(ctx context.Context, addr string, sg crypto.Signer, node ed25519.PublicKey, knock []byte) (client.Conn, error) {
		c, err := client.Dial(ctx, addr, sg, node, knock)
		if err != nil {
			return nil, err
		}
		return &countConn{Conn: c, n: &frames}, nil
	})
	item := w.put("db password", "hunter2")
	before := frames.Load()
	for _, by := range []string{"item", "member", "scope"} {
		ref := map[string]string{"item": item, "member": "alice", "scope": "ops"}[by]
		_, err := w.cl["carol"].Team("team-report", map[string]string{"by": by, "ref": ref}, nil, nil)
		if err == nil || !strings.Contains(err.Error(), "admin") {
			t.Fatalf("carol's report by %s: %v", by, err)
		}
	}
	if n := frames.Load() - before; n != 0 {
		t.Fatalf("%d frames sent for a refused report", n)
	}
	for _, a := range []map[string]string{{"by": "thing", "ref": "x"}, {"by": "item", "ref": "nothex"}, {"by": "member", "ref": "nobody"},
		{"by": "scope", "ref": ""}, {"by": "scope", "ref": "ops", "since": "-5"}} {
		if _, err := w.cl["alice"].Team("team-report", a, nil, nil); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("%v: %v", a, err)
		}
	}
}

// TestAgentReportAudited (Task 11): alice's report of an item carol was
// granted and used is made without a prompt, audited as team-log with
// "report by=item ref=ID records=N", and bob's agent verifies it and
// lists its records; a report with a byte changed is refused.
func TestAgentReportAudited(t *testing.T) {
	w := newTeamWorld(t)
	w.found()
	w.admit("carol", nil)
	item := w.put("db password", "hunter2")
	w.grant("carol", item, "1h", "")
	w.do("carol", "team-get", map[string]string{"item": item}, nil, nil)
	w.f.Advance(20 * time.Minute)
	before := w.prompts("alice")
	var rep []byte
	w.do("alice", "team-report", map[string]string{"by": "item", "ref": item}, nil, &rep)
	if w.prompts("alice") != before {
		t.Fatal("a report prompted")
	}
	n, alerts, size := ReportCounts(rep)
	if n < 5 || size == 0 {
		t.Fatalf("report %d records, log size %d", n, size)
	}
	e, ok := lastOfKind(w.env["alice"].events(t), audit.KindTeamLog)
	want := fmt.Sprintf("report by=item ref=%s records=%d alerts=%d", item, n, alerts)
	if !ok || e.Method != want || e.Decision != "allow" {
		t.Fatalf("audit %+v, want %q…", e, want)
	}
	w.sync("bob")
	var info ReportInfo
	w.do("bob", "team-report-verify", nil, rep, &info)
	if info.Signer != "alice" || len(info.Records) != n || info.LogSize != size {
		t.Fatalf("verified %+v", info)
	}
	kinds := map[string]bool{}
	for _, r := range info.Records {
		kinds[r.Kind] = true
		if r.ItemID != item {
			t.Fatalf("record of item %q", r.ItemID)
		}
	}
	for _, k := range []string{"version", "request", "grant", "release"} {
		if !kinds[k] {
			t.Fatalf("no %s in %v", k, kinds)
		}
	}
	// A report larger than the agent verifies is refused when made (T11-3).
	defer func(n int) { reportLimit = n }(reportLimit)
	reportLimit = len(rep) - 1
	if _, err := w.cl["alice"].Team("team-report", map[string]string{"by": "item", "ref": item}, nil, nil); err == nil ||
		!strings.Contains(err.Error(), "narrow it with --since") {
		t.Fatalf("a report past the bound: %v", err)
	}
	reportLimit = MaxReportSize
	bad := append([]byte(nil), rep...)
	bad[len(bad)/2] ^= 1
	if _, err := w.cl["bob"].Team("team-report-verify", nil, bad, nil); err == nil {
		t.Fatal("a changed report verified")
	}
}

// TestReportInfoCapped (ruling T12-9): a verified report's capped rows
// map to ReportInfo.Capped one for one, in order: the member by name
// (cleaned) or, with no name known, by hex id; the version from the
// proven first event; K and the first event's chain index as verified.
// A report with no capped rows has none.
func TestReportInfoCapped(t *testing.T) {
	carol, dave := [32]byte{0xca}, [32]byte{0xda}
	v := client.VerifiedReport{Signer: [32]byte{0xa1}, SignerName: "alice", Capped: []client.CappedSummary{
		{Index: 41, First: chain.Record{Kind: chain.KindFetch, Actor: carol, V: 3}, K: 17, MemberName: "carol\x1b[31m"},
		{Index: 99, First: chain.Record{Kind: chain.KindFetch, Actor: dave, V: 1}, K: 200},
	}}
	got := reportInfo(v, func([32]byte) string { return "" }).Capped
	want := []ReportCapped{
		{Member: hw.CleanText("carol\x1b[31m"), V: 3, K: 17, Index: 41},
		{Member: hex.EncodeToString(dave[:]), V: 1, K: 200, Index: 99},
	}
	if !slices.Equal(got, want) || strings.ContainsRune(got[0].Member, 0x1b) {
		t.Fatalf("capped %+v, want %+v", got, want)
	}
	v.Capped = nil
	if c := reportInfo(v, func([32]byte) string { return "" }).Capped; c != nil {
		t.Fatalf("capped %+v from a report with none", c)
	}
}
