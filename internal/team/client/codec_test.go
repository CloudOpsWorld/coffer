package client

import (
	"reflect"
	"testing"
)

func TestCodecRoundTrips(t *testing.T) {
	name, secret, err := DecodeContent(EncodeContent("db password", []byte("hunter2")))
	if err != nil || name != "db password" || string(secret) != "hunter2" {
		t.Fatalf("content: %q %q %v", name, secret, err)
	}
	for _, bad := range []string{"", "a\nb", "\x7f"} {
		if _, _, err := DecodeContent(EncodeContent(bad, nil)); err == nil {
			t.Fatalf("name %q accepted", bad)
		}
	}
	a := Anchor{Size: 7, Root: [32]byte{1}}
	if got, err := UnmarshalAnchor(a.Marshal()); err != nil || got != a {
		t.Fatalf("anchor: %v %v", got, err)
	}
	in := Inbox{Requests: [][]byte{[]byte("r")}, Joins: [][]byte{[]byte("j")}, Alarms: [][]byte{[]byte("a")}}
	if got, err := UnmarshalInbox(in.Marshal()); err != nil || !reflect.DeepEqual(got, in) {
		t.Fatalf("inbox: %+v %v", got, err)
	}
	if got, err := UnmarshalInbox(nil); err != nil || len(got.Requests) != 0 {
		t.Fatalf("empty inbox: %v", err)
	}
	ev := AuditEvent{Kind: "team-use", ItemID: [16]byte{1}, GrantID: [16]byte{2}, V: 3, Time: 4, Detail: "d"}
	if got, err := UnmarshalAuditEvent(ev.Marshal()); err != nil || got != ev {
		t.Fatalf("audit event: %+v %v", got, err)
	}
}
