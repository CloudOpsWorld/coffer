// Package ipc provides the coffer agent's local, current-user-only transport:
// a Unix domain socket inside a 0700 directory, or on Windows a named pipe
// whose DACL grants access to the current user SID only (remote clients
// rejected). It also identifies the connecting process (Peer) from the OS,
// never from anything the client sends.
//
// Endpoint names: on Unix, name is the socket path (its directory is created
// or tightened to 0700). On Windows, name is either a bare pipe name
// ("coffer-agent-alice") or a full pipe path (`\\.\pipe\coffer-agent-alice`,
// as returned by store.SocketPath).
package ipc

import "errors"

// ErrInUse is returned by Listen when a live endpoint with that name exists.
var ErrInUse = errors.New("ipc: endpoint already in use (is an agent running?)")

// ErrPeerUnknown is returned by Peer when the connection type does not
// support peer identification.
var ErrPeerUnknown = errors.New("ipc: cannot identify peer of this connection")
