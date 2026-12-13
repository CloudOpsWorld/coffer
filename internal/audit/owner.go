package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
)

// KeyedBy reports whether the log at path holds at least one keyed entry
// whose MAC verifies under one of keys (a vault's log keys): that is, whether
// the log was written by that vault, even if other entries were altered.
// Unparseable lines are skipped. The log file carries no vault id, so this
// is how a vault recognises its own log (tampered or not) as opposed to
// another vault's. A missing file holds no such entry.
func KeyedBy(path string, keys [][]byte) (bool, error) {
	f, err := openSide(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	return keyedBy(f, KeyList(keys))
}

// keyedBy is KeyedBy over the log read from r.
// A failure of keys (wiped) ends it with that error.
func keyedBy(r io.Reader, keys Keys) (bool, error) {
	sc := bufio.NewScanner(r)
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
		for i := range keys.Len() {
			want, err := entryMAC(keysMAC(keys, i), e)
			if unstopped(err) != nil {
				return false, err
			}
			if err == nil && hmac.Equal(got, want) {
				return true, nil
			}
		}
	}
	return false, sc.Err()
}
