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

// TestEditorKinds: the editor offers every field kind the vault has
// (vault.Kinds), and key blocks get a multi-line box.
func TestEditorKinds(t *testing.T) {
	src, err := os.ReadFile("js/screens/edit.js")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?s)const kinds = \[(.*?)\];`).FindSubmatch(src)
	if list == nil {
		t.Fatal("no kinds list in js/screens/edit.js")
	}
	offered := map[string]bool{}
	for _, m := range regexp.MustCompile(`"([a-z-]+)"`).FindAllSubmatch(list[1], -1) {
		offered[string(m[1])] = true
	}
	box := regexp.MustCompile(`(?s)const multiLine = \[(.*?)\];`).FindSubmatch(src)
	if box == nil {
		t.Fatal("no multiLine list in js/screens/edit.js")
	}
	for _, k := range vault.Kinds() {
		if !offered[string(k)] {
			t.Errorf("kind %q is not offered by the editor", k)
		}
	}
	for _, k := range []string{"multiline", "pem", "ssh-private-key", "pgp-private-key", "pgp-public-key"} {
		if !regexp.MustCompile(`"` + k + `"`).Match(box[1]) {
			t.Errorf("kind %q does not get a multi-line box", k)
		}
	}
}
