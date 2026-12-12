package dbus

import "io"

// NewConnUID is newConn with an explicit uid, so the connection tests run
// on Windows too (os.Getuid is -1 there).
func NewConnUID(rwc io.ReadWriteCloser, uid int) (*Conn, error) { return newConn(rwc, uid) }
