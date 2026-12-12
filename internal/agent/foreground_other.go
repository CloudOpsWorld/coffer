//go:build !windows

package agent

import "net"

// grantForeground is a no-op off Windows (see foreground_windows.go).
func grantForeground(net.Conn) {}
