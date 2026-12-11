package ipc

import (
	"net"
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
