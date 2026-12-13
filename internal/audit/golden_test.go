package audit

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// goldenV1 is a format-1 log written by coffer before items v2 (commit
// f1413ba) under key1: two keyed uses (one with Key), an unkeyed failed
// unlock, a keyed seal. Hardcoded, so a change to Event's field order or
// omitempty tags, which would quarantine every upgraded user's log, fails
// here (final review FR-8, ledger T4).
var goldenV1 = []string{
	`{"seq":1,"time":"2026-03-01T12:00:00Z","kind":"reveal","item":"github","item_id":"0123456789abcdef0123456789abcdef","requester":"/usr/bin/ssh","pid":4242,"decision":"allow","method":"presence","keyed":true,"prev":"","mac":"1a6f497a2bbc5e4f672ea280d5a57cf7350e75d38c648d6ee610013b2214d5ea"}`,
	`{"seq":2,"time":"2026-03-01T12:01:00Z","kind":"ssh-sign","item":"deploy","item_id":"fedcba9876543210fedcba9876543210","requester":"/usr/bin/ssh","pid":4243,"decision":"allow","method":"grace","key":"SHA256:abc","keyed":true,"prev":"1a6f497a2bbc5e4f672ea280d5a57cf7350e75d38c648d6ee610013b2214d5ea","mac":"679489ea66298a818fc08dddd725cde722d2d2a54b6d385406ae26b60d516db6"}`,
	`{"seq":3,"time":"2026-03-01T12:02:00Z","kind":"unlock-failed","requester":"/usr/bin/coffer","pid":7,"decision":"wrong-passphrase","keyed":false,"prev":"679489ea66298a818fc08dddd725cde722d2d2a54b6d385406ae26b60d516db6","mac":"98b22a56793ef5c9acdfe4277188bc86d28415ce48e9d73ff303532c47cce332"}`,
	`{"seq":4,"time":"2026-03-01T12:03:00Z","kind":"seal","keyed":true,"prev":"98b22a56793ef5c9acdfe4277188bc86d28415ce48e9d73ff303532c47cce332","mac":"a1da12e531624824d596313a780523a51a54ff586a2c09d931cde5b51cd213ea"}`,
}

func TestGoldenV1LogVerifies(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(p, []byte(strings.Join(goldenV1, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	head, err := hex.DecodeString("a1da12e531624824d596313a780523a51a54ff586a2c09d931cde5b51cd213ea")
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, 4, head); err != nil {
		t.Fatalf("golden v1 log: %v", err)
	}
	h, err := ItemHistory(p, vid, [][]byte{key1}, 4, head, itemA, time.Time{}, 0)
	if err != nil || len(h.Records) != 2 || h.Records[1].Event == nil || h.Records[1].Event.Kind != KindReveal ||
		h.Records[1].Unverified {
		t.Fatalf("history of the golden log: %+v %v", h.Records, err)
	}
	// Open, append (v2) and seal on top of it, as the first unlock after an
	// upgrade does.
	l, err := Open(p, vid)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	seq, mac, err := l.Append(key1, Event{Kind: KindUnlock})
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(p, vid, [][]byte{key1}, seq, mac); err != nil {
		t.Fatalf("golden v1 log with a v2 entry: %v", err)
	}
}
