package hw

import "testing"

// C-15: invisible "letters" and stacked or detached combining marks can
// hide or overlay prompt text; they become '?'. Ordinary marks of real
// scripts (one or two after a letter) are kept.
func TestCleanTextInvisibleAndMarks(t *testing.T) {
	for in, want := range map[string]string{
		"deploy\u3164\u3164key":        "deploy??key",
		"a\u115F\u1160b":               "a??b",
		"x\u2800y\uFFA0z":              "x?y?z",
		"e\u0301":                      "e\u0301",            // é, decomposed
		"\u0928\u093F":                 "\u0928\u093F",       // Devanagari ni (Mc)
		"\u0e01\u0e34\u0e48":           "\u0e01\u0e34\u0e48", // Thai with two marks
		"a\u0301\u0302\u0303\u0304":    "a\u0301\u0302??",    // a third mark in a row
		"\u0301start":                  "?start",             // mark at the start
		" \u20dd":                      " ?",                 // enclosing mark on a space
		"git.exe \u0336f\u0336o\u0336": "git.exe ?f\u0336o\u0336",
	} {
		if got := CleanText(in); got != want {
			t.Errorf("CleanText(%+q) = %+q, want %+q", in, got, want)
		}
	}
}
