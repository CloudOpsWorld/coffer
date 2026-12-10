//go:build unix && !linux && !darwin

package ipc

import "net"

// Peer is not implemented on this platform.
func Peer(c net.Conn) (int, string, error) { return 0, "", ErrPeerUnknown }

// ParentChain is not implemented on this platform.
func ParentChain(pid int, max int) []string { return nil }
