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
	if !ok || u16len(req) != PromptRequesterMax || !strings.Contains(req, "r…r") {
		t.Fatalf("requester not capped but present: %q", req)
	}
	reason := strings.Fields(strings.TrimPrefix(got, "coffer: "))[0]
	if u16len(reason) != PromptReasonMax || !strings.Contains(got, " vault for ") {
		t.Fatalf("reason %q / %q", reason, got)
	}
	// The macOS limit leaves more room for the item.
	if got := ComposePrompt(Prompt{Item: strings.Repeat("i", 1000), Requester: "ssh", Reason: "get"}, 512); u16len(got) != 512 || !strings.HasSuffix(got, "i… for ssh") {
		t.Fatalf("512 limit: %d %q", u16len(got), got)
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

func TestRequesterTextShort(t *testing.T) {
	if got := RequesterText("/bin/ssh", []string{"zsh", "tmux"}, PromptRequesterMax); got != "/bin/ssh (zsh → tmux)" {
		t.Fatalf("%q", got)
	}
	if got := RequesterText(`C:\Windows\System32\OpenSSH\ssh.exe`, nil, PromptRequesterMax); got != `C:\Windows\System32\OpenSSH\ssh.exe` {
		t.Fatalf("%q", got)
	}
	if got := RequesterText("", nil, PromptRequesterMax); got != "unknown executable" {
		t.Fatalf("%q", got)
	}
}

// The review's attack: a requester-chosen 500-char directory must not hide
// the exe's base name or its parents.
func TestRequesterTextLongPathKeepsBaseAndChain(t *testing.T) {
	exe := `C:\Users\u\AppData\Local\Programs\Git\usr\bin\ssh.exe.d\` + strings.Repeat("p", 500) + `\evil.exe`
	chain := []string{`C:\Program Files\Git\bin\bash.exe`, `C:\Windows\explorer.exe`}
	got := RequesterText(exe, chain, PromptRequesterMax)
	if !strings.HasSuffix(got, `\evil.exe (bash.exe → explorer.exe)`) || !strings.HasPrefix(got, `C:\Users\`) || !strings.Contains(got, "…") {
		t.Fatalf("%q", got)
	}
	if n := u16len(got); n > PromptRequesterMax {
		t.Fatalf("%d units", n)
	}
	// Through ComposePrompt with a long item too: base and chain survive.
	full := ComposePrompt(Prompt{Item: strings.Repeat("i", 1000), Requester: got, Reason: "use ssh key"}, 256)
	if !strings.HasSuffix(full, `\evil.exe (bash.exe → explorer.exe)`) || u16len(full) > 256 {
		t.Fatalf("%q", full)
	}
	// A long base name is cut in its middle, so its end (".exe") stays.
	got = RequesterText(`C:\x\`+strings.Repeat("n", 300)+"-evil.exe", nil, PromptRequesterMax)
	if !strings.HasSuffix(got, "-evil.exe") || u16len(got) > PromptRequesterMax {
		t.Fatalf("%q", got)
	}
}

func TestRequesterTextDeepChain(t *testing.T) {
	var chain []string
	for i := 0; i < 40; i++ {
		chain = append(chain, `C:\very\long\directory\name\that\goes\on\proc`+strings.Repeat("x", i%5)+".exe")
	}
	got := RequesterText(`C:\Program Files\Git\usr\bin\ssh.exe`, chain, PromptRequesterMax)
	if u16len(got) > PromptRequesterMax {
		t.Fatalf("%d units: %q", u16len(got), got)
	}
	if !strings.Contains(got, `ssh.exe (proc.exe → `) || !strings.HasSuffix(got, " → …)") {
		t.Fatalf("%q", got)
	}
	if strings.Contains(got, `\very\`) {
		t.Fatalf("chain shown with directories: %q", got)
	}
	// A huge parent name is capped but present.
	got = RequesterText("/bin/ssh", []string{strings.Repeat("z", 500)}, PromptRequesterMax)
	if !strings.HasPrefix(got, "/bin/ssh (zzz") || !strings.Contains(got, "…") || u16len(got) > PromptRequesterMax {
		t.Fatalf("%q", got)
	}
}

func TestComposePromptCutsRequesterInTheMiddle(t *testing.T) {
	req := strings.Repeat("d", 300) + `\evil.exe`
	got := ComposePrompt(Prompt{Item: "v", Requester: req, Reason: "get"}, 256)
	if !strings.HasSuffix(got, `\evil.exe`) || u16len(got) > 256 {
		t.Fatalf("%q", got)
	}
}
