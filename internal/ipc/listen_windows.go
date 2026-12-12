//go:build windows

package ipc

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A hand-written named-pipe transport over overlapped I/O (no go-winio: only
// golang.org/x/sys is allowed). Overlapped structs and I/O buffers live in
// heap-allocated listener/conn structs so the kernel never holds a pointer
// into a movable goroutine stack.

const (
	pipePrefix = `\\.\pipe\`
	pipeBuf    = 64 << 10
	pipeMode   = windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_WAIT | windows.PIPE_REJECT_REMOTE_CLIENTS
	dialWait   = 5 * time.Second
)

func pipePath(name string) string {
	if strings.HasPrefix(strings.ToLower(name), pipePrefix) {
		return name
	}
	return pipePrefix + name
}

type pipeAddr string

func (pipeAddr) Network() string  { return "pipe" }
func (a pipeAddr) String() string { return string(a) }

func currentUserSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("ipc: current user: %w", err)
	}
	return tu.User.Sid, nil
}

type pipeListener struct {
	path string
	p16  *uint16
	sa   *windows.SecurityAttributes

	mu        sync.Mutex
	h         windows.Handle // pending (unconnected) instance, or InvalidHandle
	closed    bool
	accepting bool
	ov        windows.Overlapped // used by the single in-flight Accept
}

// Listen creates the first instance of the pipe (FILE_FLAG_FIRST_PIPE_INSTANCE,
// so an existing pipe of that name, ours or a squatter's, is refused with
// ErrInUse). Its security descriptor names the current user as owner and has
// a protected DACL with one ACE: GENERIC_ALL for the current user SID.
func Listen(name string) (net.Listener, error) {
	me, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	sid := me.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;GA;;;" + sid + ")")
	if err != nil {
		return nil, fmt.Errorf("ipc: security descriptor: %w", err)
	}
	path := pipePath(name)
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	l := &pipeListener{path: path, p16: p16, h: windows.InvalidHandle}
	l.sa = &windows.SecurityAttributes{SecurityDescriptor: sd}
	l.sa.Length = uint32(unsafe.Sizeof(*l.sa))
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	l.ov.HEvent = ev
	h, err := l.create(true)
	if err != nil {
		windows.CloseHandle(ev)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("%w: %s", ErrInUse, path)
		}
		return nil, fmt.Errorf("ipc: create pipe %s: %w", path, err)
	}
	l.h = h
	return l, nil
}

func (l *pipeListener) create(first bool) (windows.Handle, error) {
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(l.p16, flags, pipeMode, windows.PIPE_UNLIMITED_INSTANCES, pipeBuf, pipeBuf, 0, l.sa)
}

// createNext creates a further instance and checks that it joined OUR pipe:
// a non-first instance takes the security of the existing pipe object, so
// owner and DACL are verified like the first instance's.
func (l *pipeListener) createNext() (windows.Handle, error) {
	h, err := l.create(false)
	if err != nil {
		return windows.InvalidHandle, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err == nil {
		err = onlyMe(sd, true)
	}
	if err != nil {
		windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("ipc: pipe instance security: %w", err)
	}
	return h, nil
}

// onlyMe checks that sd is owned by the current user and, if dacl, that its
// protected DACL holds exactly one ACE: allow for the current user.
func onlyMe(sd *windows.SECURITY_DESCRIPTOR, dacl bool) error {
	me, err := currentUserSID()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(me) {
		return errors.New("ipc: pipe is not owned by the current user")
	}
	if !dacl {
		return nil
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return errors.New("ipc: pipe DACL is not current-user-only")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(acl, 0, &ace); err != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		!(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(me) {
		return errors.New("ipc: pipe DACL is not current-user-only")
	}
	return nil
}

// Accept waits for a client on the pending instance, then immediately creates
// the next instance so the pipe name never disappears while serving.
func (l *pipeListener) Accept() (net.Conn, error) {
	for {
		c, retry, err := l.accept()
		if !retry {
			return c, err
		}
	}
}

func (l *pipeListener) accept() (net.Conn, bool, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, false, net.ErrClosed
	}
	if l.accepting {
		l.mu.Unlock()
		return nil, false, errors.New("ipc: concurrent Accept not supported")
	}
	if l.h == windows.InvalidHandle {
		h, err := l.createNext()
		if err != nil {
			l.mu.Unlock()
			return nil, false, fmt.Errorf("ipc: create pipe instance: %w", err)
		}
		l.h = h
	}
	h := l.h
	windows.ResetEvent(l.ov.HEvent)
	// Issued under mu so Close's CancelIoEx cannot run before it.
	err := windows.ConnectNamedPipe(h, &l.ov)
	l.accepting = true
	l.mu.Unlock()

	if errors.Is(err, windows.ERROR_IO_PENDING) {
		var n uint32
		err = windows.GetOverlappedResult(h, &l.ov, &n, true)
	}
	if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		err = nil // client connected between create and ConnectNamedPipe
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	l.accepting = false
	if l.closed {
		windows.CloseHandle(h)
		windows.CloseHandle(l.ov.HEvent)
		l.h = windows.InvalidHandle
		return nil, false, net.ErrClosed
	}
	// Create the replacement instance before closing or handing off h, so
	// the pipe name never lapses (a lapse would let another user's process
	// create a fresh pipe of that name).
	l.h = windows.InvalidHandle
	if nh, cerr := l.createNext(); cerr == nil {
		l.h = nh
	}
	if err != nil {
		windows.CloseHandle(h)
		if errors.Is(err, windows.ERROR_NO_DATA) {
			// The client connected and left already. Its request is
			// dropped on purpose: it can no longer be identified safely
			// (its pid may already belong to another process), and it
			// cannot receive the answer. Real clients wait for the answer
			// (`coffer agent stop` included).
			return nil, true, nil
		}
		return nil, false, fmt.Errorf("ipc: accept: %w", err)
	}
	c, err := newPipeConn(h, l.path, true)
	if err != nil {
		windows.CloseHandle(h)
		return nil, false, err
	}
	return c, false, nil
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.h != windows.InvalidHandle {
		if l.accepting {
			windows.CancelIoEx(l.h, &l.ov) // Accept closes the handle when it wakes
		} else {
			windows.CloseHandle(l.h)
			l.h = windows.InvalidHandle
		}
	}
	if !l.accepting {
		windows.CloseHandle(l.ov.HEvent)
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.path) }

// Dial connects to the pipe, retrying while all instances are busy. The
// client asks for identification-level impersonation only, and refuses a
// pipe not owned by the current user (a squatter's pipe).
func Dial(name string) (net.Conn, error) {
	path := pipePath(name)
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(dialWait)
	for {
		h, err := windows.CreateFile(p16, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if err == nil {
			if err := checkOwner(h); err != nil {
				windows.CloseHandle(h)
				return nil, err
			}
			c, err := newPipeConn(h, path, false)
			if err != nil {
				windows.CloseHandle(h)
			}
			return c, err
		}
		if errors.Is(err, windows.ERROR_PIPE_BUSY) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		return nil, &net.OpError{Op: "dial", Net: "pipe", Addr: pipeAddr(path), Err: err}
	}
}

func checkOwner(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("ipc: pipe owner: %w", err)
	}
	if err := onlyMe(sd, false); err != nil {
		return fmt.Errorf("%w; refusing to connect", err)
	}
	return nil
}

// pipeConn is one end of a connected pipe. Reads and writes may run
// concurrently (each has its own Overlapped, event and buffer); Close
// cancels pending I/O and waits for it before closing the handle.
type pipeConn struct {
	h      windows.Handle
	addr   pipeAddr
	server bool

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup

	rmu, wmu   sync.Mutex
	rov, wov   windows.Overlapped
	rbuf, wbuf []byte
}

func newPipeConn(h windows.Handle, path string, server bool) (*pipeConn, error) {
	c := &pipeConn{h: h, addr: pipeAddr(path), server: server,
		rbuf: make([]byte, pipeBuf), wbuf: make([]byte, pipeBuf)}
	var err error
	if c.rov.HEvent, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		return nil, err
	}
	if c.wov.HEvent, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		windows.CloseHandle(c.rov.HEvent)
		return nil, err
	}
	return c, nil
}

func (c *pipeConn) io(ov *windows.Overlapped, buf []byte, read bool) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.wg.Add(1)
	defer c.wg.Done()
	windows.ResetEvent(ov.HEvent)
	var n uint32
	var err error
	if read {
		err = windows.ReadFile(c.h, buf, &n, ov)
	} else {
		err = windows.WriteFile(c.h, buf, &n, ov)
	}
	c.mu.Unlock()
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		err = windows.GetOverlappedResult(c.h, ov, &n, true)
	}
	switch {
	case err == nil:
		return int(n), nil
	case errors.Is(err, windows.ERROR_OPERATION_ABORTED):
		return int(n), net.ErrClosed
	case read && (errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)):
		return int(n), io.EOF
	}
	return int(n), err
}

func (c *pipeConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	m := min(len(b), len(c.rbuf))
	n, err := c.io(&c.rov, c.rbuf[:m], true)
	copy(b, c.rbuf[:n])
	clear(c.rbuf[:n]) // may have carried secret bytes
	if n > 0 && err == io.EOF {
		err = nil
	}
	return n, err
}

func (c *pipeConn) Write(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	done := 0
	for done < len(b) {
		m := copy(c.wbuf, b[done:])
		n, err := c.io(&c.wov, c.wbuf[:m], false)
		clear(c.wbuf[:m])
		done += n
		if err != nil {
			return done, err
		}
		if n == 0 {
			return done, io.ErrShortWrite
		}
	}
	return done, nil
}

func (c *pipeConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	windows.CancelIoEx(c.h, nil)
	c.mu.Unlock()
	c.wg.Wait()
	// No DisconnectNamedPipe: it would discard data the peer has not read
	// yet. Closing the handle lets the peer drain the buffer, then see EOF.
	err := windows.CloseHandle(c.h)
	windows.CloseHandle(c.rov.HEvent)
	windows.CloseHandle(c.wov.HEvent)
	return err
}

func (c *pipeConn) LocalAddr() net.Addr  { return c.addr }
func (c *pipeConn) RemoteAddr() net.Addr { return c.addr }

var errNoDeadline = errors.New("ipc: deadlines are not supported on pipe connections")

func (c *pipeConn) SetDeadline(time.Time) error      { return errNoDeadline }
func (c *pipeConn) SetReadDeadline(time.Time) error  { return errNoDeadline }
func (c *pipeConn) SetWriteDeadline(time.Time) error { return errNoDeadline }

// sidSSHAgentService is the service SID of the Windows OpenSSH
// Authentication Agent service: S-1-5-80- followed by the SHA-1 of the
// upper-case service name "SSH-AGENT" (UTF-16LE) as five little-endian
// 32-bit sub-authorities (as `sc showsid ssh-agent` prints it).
const sidSSHAgentService = "S-1-5-80-2277354432-2697620045-1656008878-1855416240-261295475"

const (
	sidLocalSystem    = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

// classifyOwner: only the current user, LocalSystem and the OpenSSH agent
// service SID are expected owners of the SSH agent pipe. Administrators
// (the default owner of objects a LocalSystem service creates, but also of
// any elevated process) is reported, never silently accepted; any other
// owner, including other services, is foreign.
func classifyOwner(owner, me string) OwnerClass {
	switch owner {
	case me, sidLocalSystem, sidSSHAgentService:
		return OwnerExpected
	case sidAdministrators:
		return OwnerAdministrators
	}
	return OwnerForeign
}

// EndpointOwner reports the owner SID of the existing pipe name and its
// class (B-15). A foreign owner means another identity's process holds
// the pipe, and clients that do not check the owner (ssh.exe) send their
// requests to it.
func EndpointOwner(name string) (owner string, class OwnerClass, err error) {
	sd, err := windows.GetNamedSecurityInfo(pipePath(name), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", OwnerForeign, fmt.Errorf("ipc: pipe owner: %w", err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return "", OwnerForeign, errors.New("ipc: pipe has no owner")
	}
	me, err := currentUserSID()
	if err != nil {
		return "", OwnerForeign, err
	}
	return o.String(), classifyOwner(o.String(), me.String()), nil
}
