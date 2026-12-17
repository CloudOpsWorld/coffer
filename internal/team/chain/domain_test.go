// An external test package: teamlog imports chain (TreeHead.Chains).
package chain_test

import (
	"testing"

	"coffer/internal/team/chain"
	"coffer/internal/team/merkle"
	"coffer/internal/team/teamlog"
)

// TestLeafDomainSeparation (F20): a log entry encoding starts with its kind,
// never the label's first byte, so a chain leaf cannot equal a log leaf.
func TestLeafDomainSeparation(t *testing.T) {
	for k := 1; k <= 17; k++ {
		first := teamlog.Entry{Kind: teamlog.Kind(k)}.Marshal()[0]
		if first == chain.Label[0] || first == 'c' {
			t.Errorf("log kind %d encodes with first byte %#x, the label's", k, first)
		}
	}
	rec := chain.Record{Kind: chain.KindVersion, Scope: "ops"}.Marshal()
	if chain.LeafHash(rec) != merkle.LeafHash(rec) {
		t.Error("LeafHash is not merkle.LeafHash")
	}
}
