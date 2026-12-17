package agent

import (
	"testing"

	"coffer/internal/team/client"
	"coffer/internal/team/identity"
	"coffer/internal/team/items"
	"coffer/internal/team/proto"
	"coffer/internal/vault"
)

// TestTeamInboxFitsItsField (final review, §53 inbox limits): the inbox is
// saved in one file field of the team identity (vault.MaxFileValue). With
// every list full of the largest entries the client accepts into it, it
// still fits, so no flood of requests, joins or alarms can make the team
// state unsavable. The entry bounds follow the client's checks:
//   - a request: a Reasoned of a signed request that verifies (at most
//     items.MaxSignedRequest) and one envelope;
//   - a join: proto.UnmarshalJoin with a valid identity.Public;
//   - an alarm: a witness-signed proto.Alarm at its decoder's caps.
//
// The alerts (server-signed proto.Alert, at most proto.MaxBodyAlert) have
// a field of their own, which a full list fits too.
func TestTeamInboxFitsItsField(t *testing.T) {
	const signedOverhead = 1 + 32 + 4 + 4 + 4 + 64 // alg, signer, domain/body/sig prefixes, sig
	request := 4 + items.MaxSignedRequest + 4 + (32 + 4 + items.EnvelopeBoxSize)
	join := 4 + identity.PublicSize + 4 + proto.MaxName + 8 + 4 + proto.MaxInviteApproval + 4 + 64
	alarmBody := 16 + 8 + 8 + 4 + proto.MaxAlarmReason + 2*(4+proto.MaxAlarmHead) + 1 + 8 + 32
	alarm := signedOverhead + len(proto.DomainAlarm) + alarmBody
	fill := func(n, size int) [][]byte {
		out := make([][]byte, n)
		for i := range out {
			out[i] = make([]byte, size)
		}
		return out
	}
	in := client.Inbox{
		Requests: fill(client.MaxInboxRequests, request),
		Joins:    fill(client.MaxInboxJoins, join),
		Alarms:   fill(client.MaxInboxAlarms, alarm),
	}
	n := len(in.Marshal())
	t.Logf("worst-case inbox %d bytes (requests %d×%d, joins %d×%d, alarms %d×%d) of %d", n,
		client.MaxInboxRequests, request, client.MaxInboxJoins, join, client.MaxInboxAlarms, alarm, vault.MaxFileValue)
	if n > vault.MaxFileValue {
		t.Fatalf("worst-case inbox %d bytes > the field's %d", n, vault.MaxFileValue)
	}
	alert := signedOverhead + len(proto.DomainAlert) + proto.MaxBodyAlert
	if n := len(client.MarshalAlerts(fill(client.MaxInboxAlerts, alert))); n > vault.MaxFileValue {
		t.Fatalf("worst-case alerts %d bytes > the field's %d", n, vault.MaxFileValue)
	}
}
