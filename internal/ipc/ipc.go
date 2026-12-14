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

// ErrPathTooLong is returned by Listen and Dial on Unix when the socket
// path does not fit the system's limit (sun_path: 103 bytes on macOS, 107
// on Linux); the kernel would only say "invalid argument".
var ErrPathTooLong = errors.New("ipc: socket path too long")

// ErrForeignUser is returned by Peer when the connecting process runs as a
// different user (Unix; on Windows the pipe DACL already excludes them).
var ErrForeignUser = errors.New("ipc: peer runs as a different user")

// ErrPeerUnknown is returned by Peer when the connection type does not
// support peer identification.
var ErrPeerUnknown = errors.New("ipc: cannot identify peer of this connection")

// OwnerClass classifies the owner of an existing endpoint (EndpointOwner;
// meaningful on Windows only).
type OwnerClass int

const (
	// OwnerExpected: the current user, LocalSystem, or the OpenSSH
	// ssh-agent service SID.
	OwnerExpected OwnerClass = iota
	// OwnerAdministrators: the Administrators group, as for objects the
	// OpenSSH agent service creates but also for any elevated process.
	OwnerAdministrators
	// OwnerForeign: any other identity, including other services.
	OwnerForeign
)
