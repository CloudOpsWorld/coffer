package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTailLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	if got, err := tailLines(p, 5, 1<<20); err != nil || got != nil {
		t.Fatalf("missing file: %q, %v", got, err)
	}
	var sb strings.Builder
	for i := 1; i <= 5000; i++ {
		fmt.Fprintf(&sb, "line-%05d %s\n", i, strings.Repeat("x", 40))
	}
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := tailLines(p, 3, 1<<20)
	if err != nil || len(got) != 3 || !strings.HasPrefix(string(got[0]), "line-04998 ") || !strings.HasPrefix(string(got[2]), "line-05000 ") {
		t.Fatalf("tail 3: %q, %v", got, err)
	}
	got, _ = tailLines(p, 5000, 1<<20)
	if len(got) != 5000 || !strings.HasPrefix(string(got[0]), "line-00001 ") {
		t.Fatalf("tail all: %d lines, first %q", len(got), got[0])
	}
	got, _ = tailLines(p, 5000, 64<<10) // byte limit: only complete lines
	if len(got) == 0 || len(got) >= 5000 {
		t.Fatalf("byte-limited tail: %d lines", len(got))
	}
	for _, l := range got {
		if !strings.HasPrefix(string(l), "line-") || len(l) != 51 {
			t.Fatalf("partial line returned: %q", l)
		}
	}
}

// FR-2: audit-show reads the log through the regular-file opener: a
// directory (or, on unix, a FIFO: tail_unix_test.go) at the log path is
// an error, never read or waited on.
func TestTailLinesRefusesNonRegular(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := tailLines(p, 5, 1<<20); err == nil {
		t.Fatalf("directory at the log path: %q, no error", got)
	}
}
