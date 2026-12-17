package proto

import (
	"testing"
	"time"
)

// TestBatchTree (T11-5): each alert of a batch, and its overflow counts,
// are proven against the batch's root alone (its leaf, salt and path);
// an edited alert, count, salt, slot or path is refused; the slots are
// distinct and depend on the seed, as does the root (so another seed's
// tree proves nothing); the rest of the batch (High, Carried, Log, the
// exclusions) is committed too.
func TestBatchTree(t *testing.T) {
	b := AlertBatch{High: 9, Carried: 3, Log: 4, Alerts: []Alert{testAlert(), {Rule: RuleDecoy, Count: 1}, testAlert()},
		Overflow: map[uint8]uint32{RuleOffHours: 2}, Seed: [32]byte{5}}
	b.Alerts[2].Count = 7
	tr := b.Tree()
	root := tr.Root()
	if root != b.Root() {
		t.Fatal("the root is not deterministic")
	}
	slots, of, rest := b.Slots()
	seen := map[uint16]bool{of: true, rest: true}
	for _, s := range slots {
		if seen[s] {
			t.Fatalf("slot %d twice", s)
		}
		seen[s] = true
	}
	if len(seen) != len(b.Alerts)+2 {
		t.Fatalf("the overflow and rest slots collide: %v %d %d", slots, of, rest)
	}
	for i, a := range b.Alerts {
		p := b.Prove(tr, slots[i])
		if err := p.Verify(AlertLeaf(p.Salt, a), root); err != nil {
			t.Fatalf("alert %d: %v", i, err)
		}
		edited := a
		edited.Count++
		if p.Verify(AlertLeaf(p.Salt, edited), root) == nil {
			t.Fatalf("alert %d edited: proven", i)
		}
		bad := p
		bad.Salt[0] ^= 1
		if bad.Verify(AlertLeaf(bad.Salt, a), root) == nil {
			t.Fatalf("alert %d, another salt: proven", i)
		}
		bad = p
		bad.Slot ^= 1
		if bad.Verify(AlertLeaf(p.Salt, a), root) == nil {
			t.Fatalf("alert %d, another slot: proven", i)
		}
		bad = p
		bad.Path = append([][32]byte{}, p.Path...)
		bad.Path[3][0] ^= 1
		if bad.Verify(AlertLeaf(p.Salt, a), root) == nil {
			t.Fatalf("alert %d, another path: proven", i)
		}
		if (BatchProof{Slot: p.Slot, Salt: p.Salt, Path: p.Path[1:]}).Verify(AlertLeaf(p.Salt, a), root) == nil {
			t.Fatalf("alert %d, a short path: proven", i)
		}
	}
	op := b.Prove(tr, of)
	if err := op.Verify(OverflowLeaf(op.Salt, b.Overflow), root); err != nil {
		t.Fatalf("overflow: %v", err)
	}
	if op.Verify(OverflowLeaf(op.Salt, map[uint8]uint32{RuleOffHours: 3}), root) == nil {
		t.Fatal("an edited count: proven")
	}
	// An alert's proof is not the counts' (labelled leaves).
	if b.Prove(tr, slots[0]).Verify(OverflowLeaf(BatchSalt(b.Seed, slots[0]), b.Overflow), root) == nil {
		t.Fatal("the counts proven at an alert's slot")
	}
	other := b
	other.Seed[0]++
	if s2, _, _ := other.Slots(); s2[0] == slots[0] && s2[1] == slots[1] || other.Root() == root {
		t.Fatal("another seed, the same slots or root")
	}
	for name, edit := range map[string]func(c *AlertBatch){
		"high": func(c *AlertBatch) { c.High++ }, "carried": func(c *AlertBatch) { c.Carried++ },
		"log": func(c *AlertBatch) { c.Log++ }, "exclusions": func(c *AlertBatch) { c.Exclude = [][][32]byte{{{1}}, nil, nil} },
	} {
		c := b
		edit(&c)
		if c.Root() == root {
			t.Errorf("%s not committed", name)
		}
	}
	// The largest batch's tree, as built under the server's lock at every
	// batch with that many decoy alerts waiting (reported, T11-5).
	full := AlertBatch{Alerts: make([]Alert, MaxBatchAlerts), Seed: [32]byte{1}}
	for i := range full.Alerts {
		full.Alerts[i] = largestAlert()
	}
	start := time.Now()
	full.Root()
	t.Logf("a full batch's tree (%d alerts): %v; an empty batch's: %v", MaxBatchAlerts, time.Since(start), timeRoot(AlertBatch{}))
}

func timeRoot(b AlertBatch) time.Duration {
	start := time.Now()
	b.Root()
	return time.Since(start)
}

// TestDomainsDistinct (P6-21 as amended): the proto package's signature
// domains, team/report-page among them, are all distinct.
func TestDomainsDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range []string{DomainAlert, DomainAudit, DomainInvite, DomainInviteCancel, DomainJoin, DomainAlarm,
		DomainReport, DomainReportPage, DomainBadReport, DomainSetting} {
		if seen[d] {
			t.Fatalf("domain %q twice", d)
		}
		seen[d] = true
	}
	if DomainReportPage != "team/report-page" {
		t.Fatalf("DomainReportPage %q", DomainReportPage)
	}
}
