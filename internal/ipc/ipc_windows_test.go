package ipc

import (
	"io"
	"net"
	"os"
	"strconv"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func checkOnlyCurrentUser(t *testing.T, l net.Listener, _ string) {
	t.Helper()
	pl := l.(*pipeListener)
	pl.mu.Lock()
	h := pl.h
	pl.mu.Unlock()
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo: %v", err)
	}
	me, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !owner.Equals(me) {
		t.Fatalf("owner = %v (%v), want %v", owner, err, me)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("DACL: %v (nil=%v)", err, dacl == nil)
	}
	if dacl.AceCount != 1 {
		t.Fatalf("DACL has %d ACEs, want exactly 1 (sd=%s)", dacl.AceCount, sd)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatalf("GetAce: %v", err)
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		t.Fatalf("ACE type %d, want allow", ace.Header.AceType)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !sid.Equals(me) {
		t.Fatalf("ACE SID %v, want current user %v", sid, me)
	}
	ctl, _, err := sd.Control()
	if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("DACL not protected from inheritance (control %#x, %v)", ctl, err)
	}
}

func TestOnlyMeRejectsForeignOwnerOrDACL(t *testing.T) {
	me, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, sddl := range []string{
		"O:SYD:P(A;;GA;;;SY)",                                               // owned by SYSTEM (a squatter)
		"O:" + me.String() + "D:P(A;;GA;;;WD)",                              // ours, but world-accessible
		"O:" + me.String() + "D:P(A;;GA;;;" + me.String() + ")(A;;GA;;;WD)", // extra ACE
	} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		if onlyMe(sd, true) == nil {
			t.Fatalf("onlyMe accepted %s", sddl)
		}
	}
	sd, _ := windows.SecurityDescriptorFromString("O:" + me.String() + "D:P(A;;GA;;;" + me.String() + ")")
	if err := onlyMe(sd, true); err != nil {
		t.Fatalf("onlyMe rejected our own descriptor: %v", err)
	}
}

func TestServerPID(t *testing.T) {
	name := "coffer-test-serverpid-" + strconv.Itoa(os.Getpid())
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			if _, err := ServerPID(c); err != ErrPeerUnknown {
				t.Errorf("ServerPID on a server conn: %v, want ErrPeerUnknown", err)
			}
			c.Close()
		}
	}()
	c, err := Dial(name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pid, err := ServerPID(c)
	if err != nil || pid != os.Getpid() {
		t.Fatalf("ServerPID = %d, %v; want %d", pid, err, os.Getpid())
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := ServerPID(a); err != ErrPeerUnknown {
		t.Fatalf("ServerPID(net.Pipe) = %v", err)
	}
}

// TestClientGoneBeforeAcceptIsServed: a client that connects, writes and
// closes before the server's Accept (ConnectNamedPipe then reports
// ERROR_NO_DATA) is still handed over, with its request readable and its
// pid known (it used to be dropped: the agent's flaky
// TestShutdownStopsEvenIfClientGone).
func TestClientGoneBeforeAcceptIsServed(t *testing.T) {
	name := testName(t)
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := Dial(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("request\n")); err != nil {
		t.Fatal(err)
	}
	c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer s.Close()
	if pid, _, err := Peer(s); err != nil || pid != os.Getpid() {
		t.Fatalf("Peer = %d, %v; want %d", pid, err, os.Getpid())
	}
	b, err := io.ReadAll(s)
	if err != nil || string(b) != "request\n" {
		t.Fatalf("read %q, %v; want the request", b, err)
	}
}
