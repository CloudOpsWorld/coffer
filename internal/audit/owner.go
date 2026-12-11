package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"os"
)

// KeyedBy reports whether the log at path holds at least one keyed entry
// whose MAC verifies under one of keys (a vault's log keys): that is, whether
// the log was written by that vault, even if other entries were altered.
// Unparseable lines are skipped. The log file carries no vault id, so this
// is how a vault recognises its own log (tampered or not) as opposed to
// another vault's. A missing file holds no such entry.
func KeyedBy(path string, keys [][]byte) (bool, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		var e Event
		if len(line) == 0 || json.Unmarshal(line, &e) != nil || !e.Keyed {
			continue
		}
		got, err := hex.DecodeString(e.MAC)
		if err != nil {
			continue
		}
		for _, k := range keys {
			if want, err := macOf(k, e); err == nil && hmac.Equal(got, want) {
				return true, nil
			}
		}
	}
	return false, sc.Err()
}
