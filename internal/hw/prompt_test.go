package hw

import (
	"strings"
	"testing"
	"unicode/utf16"
)

func u16len(s string) int { return len(utf16.Encode([]rune(s))) }

func TestComposePromptShort(t *testing.T) {
	if got := ComposePrompt(Prompt{Item: "vault", Reason: "unlock"}, 256); got != "coffer: unlock vault" {
		t.Fatalf("%q", got)
	}
	if got := ComposePrompt(Prompt{Item: "github\x1b[2J", Requester: "git", Reason: "get"}, 256); got != "coffer: get github?[2J for git" {
		t.Fatalf("%q", got)
	}
}

func TestComposePromptLongItemKeepsRequester(t *testing.T) {
	req := `C:\Program Files\Git\usr\bin\ssh.exe`
	got := ComposePrompt(Prompt{Item: strings.Repeat("x", 1000), Requester: req, Reason: "sign with"}, 256)
	if !strings.HasSuffix(got, " for "+req) || !strings.HasPrefix(got, "coffer: sign with xxx") {
		t.Fatalf("requester lost: %q", got)
	}
	if n := u16len(got); n > 256 || n < 250 {
		t.Fatalf("%d UTF-16 units", n)
	}
	if !strings.Contains(got, "x… for ") {
		t.Fatalf("item not cut with an ellipsis: %q", got)
	}
	// Surrogate pairs are never split.
	got = ComposePrompt(Prompt{Item: strings.Repeat("😀", 500), Requester: "git", Reason: "get"}, 256)
	if strings.ContainsRune(got, '\uFFFD') || u16len(got) > 256 || !strings.HasSuffix(got, "… for git") {
		t.Fatalf("%q", got)
	}
}

func TestComposePromptCapsRequesterAndReason(t *testing.T) {
	got := ComposePrompt(Prompt{Item: "vault", Requester: strings.Repeat("r", 5000), Reason: strings.Repeat("q", 500)}, 256)
	if u16len(got) > 256 {
		t.Fatalf("%d units", u16len(got))
	}
	_, req, ok := strings.Cut(got, " for ")
	if !ok || u16len(req) != PromptRequesterMax || !strings.HasSuffix(req, "r…") {
		t.Fatalf("requester not capped but present: %q", req)
	}
	reason := strings.Fields(strings.TrimPrefix(got, "coffer: "))[0]
	if u16len(reason) != PromptReasonMax || !strings.Contains(got, " vault for ") {
		t.Fatalf("reason %q / %q", reason, got)
	}
	// The macOS limit leaves room for the whole (CleanText-capped, 256
	// rune) item.
	if got := ComposePrompt(Prompt{Item: strings.Repeat("i", 1000), Requester: "ssh", Reason: "get"}, 512); got != "coffer: get "+strings.Repeat("i", 256)+" for ssh" {
		t.Fatalf("512 limit: %q", got)
	}
}

func TestComposePromptCollapsesWhitespace(t *testing.T) {
	got := ComposePrompt(Prompt{Item: "  my     item  ", Requester: " git    ssh ", Reason: "get   "}, 256)
	if got != "coffer: get my item for git ssh" {
		t.Fatalf("%q", got)
	}
	// Tabs/newlines are '?' after CleanText, so they cannot hide text either.
	if got := ComposePrompt(Prompt{Item: "a\t\t\tb", Reason: "get"}, 256); got != "coffer: get a???b" {
		t.Fatalf("%q", got)
	}
}
