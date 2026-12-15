package ui

import (
	"os"
	"regexp"
	"testing"

	"coffer/internal/vault"
)

// TestTypeLabels: every item type the vault offers (vault.Catalogue, the
// agent's "types" reply) has a people-facing label in js/format.js, so a
// new type cannot show up as its raw id.
func TestTypeLabels(t *testing.T) {
	src, err := os.ReadFile("js/format.js")
	if err != nil {
		t.Fatal(err)
	}
	obj := regexp.MustCompile(`(?s)const labels = \{(.*?)\};`).FindSubmatch(src)
	if obj == nil {
		t.Fatal("no labels object in js/format.js")
	}
	labels := map[string]string{}
	for _, m := range regexp.MustCompile(`"?([a-z-]+)"?\s*:\s*"([^"]+)"`).FindAllSubmatch(obj[1], -1) {
		labels[string(m[1])] = string(m[2])
	}
	cat := vault.Catalogue()
	if len(cat) == 0 {
		t.Fatal("empty catalogue")
	}
	known := map[string]bool{}
	for _, ti := range cat {
		name := string(ti.Type)
		known[name] = true
		if l := labels[name]; l == "" || l == name {
			t.Errorf("type %q has no label in js/format.js", name)
		}
	}
	for k := range labels {
		if !known[k] {
			t.Errorf("label for %q, which is not a vault type", k)
		}
	}
}
