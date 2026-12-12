//go:build realhw && windows

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// probeNVIndex is the test NV index the probe defines and removes. It lies
// just above coffer's per-user counter block 0x01AC0000-0x01AC0FFF
// (controller rulings, which superseded R19's single index 0x01AC0FFE), so
// the probe never touches a user's counter and a leftover never takes a
// user's slot (audit C-18; TestProbeNVIndexOutsideCofferBlock). It is in the
// TCG owner range 0x01800000-0x01BFFFFF, outside the 0x0182xxxx-0x0188xxxx
// block the registry lists for Microsoft.
const probeNVIndex = 0x01AC1000

var (
	tbsDLL                = windows.NewLazySystemDLL("tbs.dll")
	procTbsiContextCreate = tbsDLL.NewProc("Tbsi_Context_Create")
	procTbsipContextClose = tbsDLL.NewProc("Tbsip_Context_Close")
	procTbsipSubmitCmd    = tbsDLL.NewProc("Tbsip_Submit_Command")
	procTbsiGetDeviceInfo = tbsDLL.NewProc("Tbsi_GetDeviceInfo")
	procTbsiGetOwnerAuth  = tbsDLL.NewProc("Tbsi_Get_OwnerAuth")
)

const (
	tpmVersion20          = 2 // TPM_VERSION_20 (TBS_CONTEXT_PARAMS2.version)
	tbsIncludeTPM20       = 1 << 2
	tbsLocalityZero       = 0
	tbsPriorityNormal     = 200
	tbsOwnerAuthEndorse20 = 12
	tbsOwnerAuthStorage20 = 13
)

type tbsContextParams2 struct {
	version uint32
	flags   uint32
}

type tpmDeviceInfo struct {
	structVersion    uint32
	tpmVersion       uint32
	tpmInterfaceType uint32
	tpmImpRevision   uint32
}

type tbs struct {
	mu sync.Mutex
	h  uintptr
}

func step(name string) { fmt.Printf("\n== %s\n", name) }

// submit sends one command and returns the parsed response. It prints the
// raw TBS result and TPM response code for every attempt.
func (t *tbs) submit(label string, cmd []byte, nHandles int) (response, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for attempt := 1; ; attempt++ {
		out := make([]byte, 4096)
		n := uint32(len(out))
		r1, _, _ := procTbsipSubmitCmd.Call(t.h, tbsLocalityZero, tbsPriorityNormal,
			uintptr(unsafe.Pointer(&cmd[0])), uintptr(len(cmd)),
			uintptr(unsafe.Pointer(&out[0])), uintptr(unsafe.Pointer(&n)))
		if r1 != 0 {
			fmt.Printf("  %s: Tbsip_Submit_Command = 0x%08X (%s)\n", label, uint32(r1), tbsString(uint32(r1)))
			return response{}, fmt.Errorf("TBS 0x%08X", uint32(r1))
		}
		resp, err := parseResponse(out[:n], nHandles)
		if err != nil {
			fmt.Printf("  %s: TBS ok, bad response: %v (raw % X)\n", label, err, out[:min(int(n), 32)])
			return resp, err
		}
		fmt.Printf("  %s: TBS=0x00000000 TPM rc=0x%08X %s\n", label, resp.rc, rcString(resp.rc))
		if isRetry(resp.rc) && attempt < 5 {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		return resp, nil
	}
}

func tbsString(r uint32) string {
	names := map[uint32]string{
		0x80284001: "TBS_E_INTERNAL_ERROR", 0x80284002: "TBS_E_BAD_PARAMETER",
		0x80284003: "TBS_E_INVALID_OUTPUT_POINTER", 0x80284004: "TBS_E_INVALID_CONTEXT",
		0x80284005: "TBS_E_INSUFFICIENT_BUFFER", 0x80284006: "TBS_E_IOERROR",
		0x80284007: "TBS_E_INVALID_CONTEXT_PARAM", 0x80284008: "TBS_E_SERVICE_NOT_RUNNING",
		0x80284009: "TBS_E_TOO_MANY_TBS_CONTEXTS", 0x8028400A: "TBS_E_TOO_MANY_RESOURCES",
		0x8028400B: "TBS_E_SERVICE_START_PENDING", 0x8028400D: "TBS_E_COMMAND_CANCELED",
		0x8028400E: "TBS_E_BUFFER_TOO_LARGE", 0x8028400F: "TBS_E_TPM_NOT_FOUND",
		0x80284010: "TBS_E_SERVICE_DISABLED", 0x80284012: "TBS_E_ACCESS_DENIED",
		0x80284015: "TBS_E_OWNERAUTH_NOT_FOUND", 0x80280400: "TPM_E_COMMAND_BLOCKED",
	}
	if s, ok := names[r]; ok {
		return s
	}
	return "unknown"
}

func runProbe(o options) int {
	fmt.Println("cofferprobe (Plan 2 Task 1 spike)", time.Now().Format(time.RFC3339))
	sysInfo()
	failed := false
	if !o.skipTPM {
		if err := probeTPM(o); err != nil {
			fmt.Println("TPM part stopped:", err)
			failed = true
		}
	}
	if !o.skipHello {
		if err := probeNGC(o); err != nil {
			fmt.Println("NGC part stopped:", err)
			failed = true
		}
	} else {
		fmt.Println("\n(skipping Windows Hello / NGC part: -skip-hello)")
	}
	if failed {
		return 1
	}
	return 0
}

func sysInfo() {
	step("system")
	v := windows.RtlGetVersion()
	fmt.Printf("  Windows %d.%d build %d\n", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	tok := windows.GetCurrentProcessToken()
	fmt.Printf("  process elevated: %v (run this probe from a NON-elevated terminal)\n", tok.IsElevated())
	if u, err := tok.GetTokenUser(); err == nil {
		fmt.Printf("  user SID: %s\n", u.User.Sid.String())
	}
	v32, err := regDWORD(`SOFTWARE\Policies\Microsoft\TPM`, "OSManagedAuthLevel")
	if err != nil {
		fmt.Printf("  HKLM\\SOFTWARE\\Policies\\Microsoft\\TPM OSManagedAuthLevel: not set (%v) -> OS default applies\n", err)
	} else {
		fmt.Printf("  HKLM\\SOFTWARE\\Policies\\Microsoft\\TPM OSManagedAuthLevel = %d\n", v32)
	}
}

func regDWORD(path, name string) (uint32, error) {
	var k windows.Handle
	p, _ := windows.UTF16PtrFromString(path)
	if err := windows.RegOpenKeyEx(windows.HKEY_LOCAL_MACHINE, p, 0, windows.KEY_READ|windows.KEY_WOW64_64KEY, &k); err != nil {
		return 0, err
	}
	defer windows.RegCloseKey(k)
	n, _ := windows.UTF16PtrFromString(name)
	var typ, v uint32
	size := uint32(4)
	if err := windows.RegQueryValueEx(k, n, nil, &typ, (*byte)(unsafe.Pointer(&v)), &size); err != nil {
		return 0, err
	}
	if typ != windows.REG_DWORD {
		return 0, fmt.Errorf("type %d, not REG_DWORD", typ)
	}
	return v, nil
}

func probeTPM(o options) error {
	step("TBS device info (read-only)")
	var di tpmDeviceInfo
	r1, _, _ := procTbsiGetDeviceInfo.Call(unsafe.Sizeof(di), uintptr(unsafe.Pointer(&di)))
	fmt.Printf("  Tbsi_GetDeviceInfo = 0x%08X (%s): structVersion=%d tpmVersion=%d interfaceType=%d impRevision=%d\n",
		uint32(r1), tbsString(uint32(r1)), di.structVersion, di.tpmVersion, di.tpmInterfaceType, di.tpmImpRevision)

	step("TBS context (standard-user access)")
	params := tbsContextParams2{version: tpmVersion20, flags: tbsIncludeTPM20}
	t := &tbs{}
	r1, _, _ = procTbsiContextCreate.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&t.h)))
	fmt.Printf("  Tbsi_Context_Create = 0x%08X (%s)\n", uint32(r1), tbsString(uint32(r1)))
	if r1 != 0 {
		return errors.New("no TBS context")
	}
	undo.push("close TBS context", func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		r, _, _ := procTbsipContextClose.Call(t.h)
		fmt.Printf("  Tbsip_Context_Close = 0x%08X\n", uint32(r))
	})

	step("Tbsi_Get_OwnerAuth (presence and length only; the value is never printed)")
	for _, typ := range []uint32{tbsOwnerAuthStorage20, tbsOwnerAuthEndorse20} {
		b := make([]byte, 256)
		n := uint32(len(b))
		r, _, _ := procTbsiGetOwnerAuth.Call(t.h, uintptr(typ), uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			fmt.Printf("  type %d: TBS_SUCCESS, %d bytes held by Windows\n", typ, n)
		} else {
			fmt.Printf("  type %d: 0x%08X (%s)\n", typ, uint32(r), tbsString(uint32(r)))
		}
		clear(b)
	}

	if o.cleanup {
		return cleanupNV(t)
	}

	perm, err := readProperties(t)
	if err != nil {
		return err
	}
	listHandles(t, "NV indices", 0x01000000, 0x01FFFFFF)
	listHandles(t, "persistent objects", 0x81000000, 0x81FFFFFF)
	step("ReadPublic 0x81000001 (Windows SRK, if persisted) (read-only)")
	if resp, err := t.submit("ReadPublic", command(ccReadPublic, []uint32{0x81000001}, false, nil), 0); err == nil && resp.rc == 0 {
		r := reader{p: resp.params}
		pub := reader{p: r.tpm2b()}
		fmt.Printf("  type=0x%04X nameAlg=0x%04X objectAttributes=0x%08X\n", pub.u16(), pub.u16(), pub.u32())
	}

	if perm&permInLockout != 0 {
		return errors.New("TPM is in DA lockout: stopping before any authorized command")
	}
	if o.readOnly {
		fmt.Println("\n(-tpm-read-only: skipping CreatePrimary / sealing / NV steps)")
		return nil
	}

	ownerOK := perm&permOwnerAuthSet == 0
	endorseOK := perm&permEndorsementAuthSet == 0
	step("CreatePrimary under TPM_RH_OWNER (empty auth, ECC P-256 storage template)")
	if !ownerOK {
		fmt.Println("  SKIPPED: ownerAuthSet=1, the probe never guesses an owner auth")
	} else {
		ownerPrimaryAndSeal(t)
	}
	step("CreatePrimary under TPM_RH_ENDORSEMENT (empty auth)")
	if !endorseOK {
		fmt.Println("  SKIPPED: endorsementAuthSet=1")
	} else if _, release, ok := createPrimary(t, rhEndorsement); ok {
		release()
	}
	step(fmt.Sprintf("NV counter at test index 0x%08X", probeNVIndex))
	if !ownerOK {
		fmt.Println("  SKIPPED: NV_DefineSpace needs owner auth and ownerAuthSet=1")
		return nil
	}
	return probeNVCounter(t)
}

var ptNames = map[uint32]string{
	0x100: "FAMILY_INDICATOR", 0x101: "LEVEL", 0x102: "REVISION", 0x103: "DAY_OF_YEAR", 0x104: "YEAR",
	0x105: "MANUFACTURER", 0x106: "VENDOR_STRING_1", 0x107: "VENDOR_STRING_2", 0x108: "VENDOR_STRING_3",
	0x109: "VENDOR_STRING_4", 0x10A: "VENDOR_TPM_TYPE", 0x10B: "FIRMWARE_VERSION_1", 0x10C: "FIRMWARE_VERSION_2",
	0x10D: "INPUT_BUFFER", 0x10E: "HR_TRANSIENT_MIN", 0x10F: "HR_PERSISTENT_MIN", 0x110: "HR_LOADED_MIN",
	0x111: "ACTIVE_SESSIONS_MAX", 0x112: "PCR_COUNT", 0x113: "PCR_SELECT_MIN", 0x114: "CONTEXT_GAP_MAX",
	0x116: "NV_COUNTERS_MAX", 0x117: "NV_INDEX_MAX", 0x118: "MEMORY", 0x119: "CLOCK_UPDATE",
	0x11A: "CONTEXT_HASH", 0x11B: "CONTEXT_SYM", 0x11C: "CONTEXT_SYM_SIZE", 0x11D: "ORDERLY_COUNT",
	0x11E: "MAX_COMMAND_SIZE", 0x11F: "MAX_RESPONSE_SIZE", 0x120: "MAX_DIGEST", 0x121: "MAX_OBJECT_CONTEXT",
	0x122: "MAX_SESSION_CONTEXT", 0x123: "PS_FAMILY_INDICATOR", 0x124: "PS_LEVEL", 0x125: "PS_REVISION",
	0x126: "PS_DAY_OF_YEAR", 0x127: "PS_YEAR", 0x128: "SPLIT_MAX", 0x129: "TOTAL_COMMANDS",
	0x12A: "LIBRARY_COMMANDS", 0x12B: "VENDOR_COMMANDS", 0x12C: "NV_BUFFER_MAX", 0x12D: "MODES",
	0x12E: "MAX_CAP_BUFFER",
	0x200: "PERMANENT", 0x201: "STARTUP_CLEAR", 0x202: "HR_NV_INDEX", 0x203: "HR_LOADED",
	0x204: "HR_LOADED_AVAIL", 0x205: "HR_ACTIVE", 0x206: "HR_ACTIVE_AVAIL", 0x207: "HR_TRANSIENT_AVAIL",
	0x208: "HR_PERSISTENT", 0x209: "HR_PERSISTENT_AVAIL", 0x20A: "NV_COUNTERS", 0x20B: "NV_COUNTERS_AVAIL",
	0x20C: "ALGORITHM_SET", 0x20D: "LOADED_CURVES", 0x20E: "LOCKOUT_COUNTER", 0x20F: "MAX_AUTH_FAIL",
	0x210: "LOCKOUT_INTERVAL", 0x211: "LOCKOUT_RECOVERY", 0x212: "NV_WRITE_RECOVERY",
	0x213: "AUDIT_COUNTER_0", 0x214: "AUDIT_COUNTER_1",
}

func ascii4(v uint32) string {
	b := binary.BigEndian.AppendUint32(nil, v)
	return string(bytes.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7E {
			return -1
		}
		return r
	}, b))
}

// readProperties prints PT_FIXED and PT_VAR (GetCapability, read-only) and
// returns TPMA_PERMANENT.
func readProperties(t *tbs) (uint32, error) {
	step("GetCapability(TPM_PROPERTIES) PT_FIXED and PT_VAR (read-only)")
	var perm uint32
	gotPerm := false
	for _, start := range []uint32{ptFixed, ptVar} {
		prop := start
		for {
			resp, err := t.submit(fmt.Sprintf("GetCapability(props from 0x%X)", prop),
				command(ccGetCapability, nil, false, getCapabilityParams(capTPMProperties, prop, 64)), 0)
			if err != nil || resp.rc != 0 {
				return 0, errors.New("GetCapability failed")
			}
			r := reader{p: resp.params}
			more := r.u8()
			_ = r.u32() // capability
			count := r.u32()
			last := prop
			for i := uint32(0); i < count && r.err == nil; i++ {
				p, v := r.u32(), r.u32()
				last = p
				if p >= start+0x100 {
					more = 0
					break
				}
				extra := ""
				switch p {
				case 0x105, 0x106, 0x107, 0x108, 0x109:
					extra = fmt.Sprintf(" %q", ascii4(v))
				case ptPermanent:
					perm, gotPerm = v, true
					extra = fmt.Sprintf(" ownerAuthSet=%d endorsementAuthSet=%d lockoutAuthSet=%d disableClear=%d inLockout=%d tpmGeneratedEPS=%d",
						b2i(v&permOwnerAuthSet), b2i(v&permEndorsementAuthSet), b2i(v&permLockoutAuthSet),
						b2i(v&permDisableClear), b2i(v&permInLockout), b2i(v&permTPMGeneratedEPS))
				}
				fmt.Printf("    TPM_PT_%-20s (0x%03X) = 0x%08X (%d)%s\n", ptNames[p], p, v, v, extra)
			}
			if r.err != nil {
				return 0, r.err
			}
			if more == 0 || count == 0 {
				break
			}
			prop = last + 1
		}
	}
	if !gotPerm {
		return 0, errors.New("TPM_PT_PERMANENT not returned: cannot tell whether owner auth is empty, stopping")
	}
	return perm, nil
}

func b2i(v uint32) int {
	if v != 0 {
		return 1
	}
	return 0
}

// listHandles prints the handles in [first,last] (GetCapability, read-only).
func listHandles(t *tbs, what string, first, last uint32) {
	step(fmt.Sprintf("GetCapability(TPM_CAP_HANDLES) %s 0x%08X.. (read-only)", what, first))
	h := first
	total := 0
	for {
		resp, err := t.submit("GetCapability(handles)", command(ccGetCapability, nil, false, getCapabilityParams(capHandles, h, 128)), 0)
		if err != nil || resp.rc != 0 {
			return
		}
		r := reader{p: resp.params}
		more := r.u8()
		_ = r.u32()
		count := r.u32()
		for i := uint32(0); i < count && r.err == nil; i++ {
			v := r.u32()
			if v > last {
				more = 0
				break
			}
			fmt.Printf("    0x%08X\n", v)
			total++
			h = v + 1
		}
		if more == 0 || count == 0 || r.err != nil {
			break
		}
	}
	fmt.Printf("  %d %s\n", total, what)
}

// createPrimary creates a primary key and registers its flush; release
// flushes it now (once).
func createPrimary(t *tbs, hierarchy uint32) (uint32, func(), bool) {
	start := time.Now()
	resp, err := t.submit("CreatePrimary", command(ccCreatePrimary, []uint32{hierarchy}, true, createPrimaryParams(eccStorageTemplate())), 1)
	if err != nil || resp.rc != 0 {
		return 0, nil, false
	}
	h := resp.handles[0]
	fmt.Printf("  primary handle 0x%08X (%v)\n", h, time.Since(start).Round(time.Millisecond))
	return h, undo.push(fmt.Sprintf("flush 0x%08X", h), func() { flushNow(t, h) }), true
}

func flushNow(t *tbs, h uint32) {
	var p buf
	p.u32(h)
	_, _ = t.submit(fmt.Sprintf("FlushContext(0x%08X)", h), command(ccFlushContext, nil, false, p), 0)
}

// ownerPrimaryAndSeal: CreatePrimary(owner), then Create/Load/Unseal of a
// 32-byte random secret (the Linux device-slot shape), then flush both.
func ownerPrimaryAndSeal(t *tbs) {
	parent, releaseParent, ok := createPrimary(t, rhOwner)
	if !ok {
		return
	}
	defer releaseParent()
	step("Create + Load + Unseal a sealed 32-byte object under the owner primary")
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		fmt.Println("  rand:", err)
		return
	}
	defer clear(secret)
	resp, err := t.submit("Create(sealed)", command(ccCreate, []uint32{parent}, true, createParams(sealedTemplate(), secret)), 0)
	if err != nil || resp.rc != 0 {
		return
	}
	r := reader{p: resp.params}
	priv, pub := r.tpm2b(), r.tpm2b()
	if r.err != nil {
		fmt.Println("  parse Create:", r.err)
		return
	}
	var lp buf
	lp.tpm2b(priv)
	lp.tpm2b(pub)
	resp, err = t.submit("Load", command(ccLoad, []uint32{parent}, true, lp), 1)
	if err != nil || resp.rc != 0 {
		return
	}
	obj := resp.handles[0]
	defer undo.push(fmt.Sprintf("flush 0x%08X", obj), func() { flushNow(t, obj) })()
	resp, err = t.submit("Unseal", command(ccUnseal, []uint32{obj}, true, nil), 0)
	if err != nil || resp.rc != 0 {
		return
	}
	ur := reader{p: resp.params}
	out := ur.tpm2b()
	fmt.Printf("  unsealed %d bytes, equal to sealed secret: %v\n", len(out), bytes.Equal(out, secret))
	clear(out)
}

func nvReadPublic(t *tbs, index uint32) (nvPub, uint32, error) {
	resp, err := t.submit("NV_ReadPublic", command(ccNVReadPublic, []uint32{index}, false, nil), 0)
	if err != nil {
		return nvPub{}, 0, err
	}
	if resp.rc != 0 {
		return nvPub{}, resp.rc, nil
	}
	p, err := parseNVPublic(resp.params)
	if err == nil {
		fmt.Printf("    index=0x%08X nameAlg=0x%04X attributes=0x%08X authPolicy=%d bytes dataSize=%d\n",
			p.index, p.nameAlg, p.attrs, len(p.authPolicy), p.size)
	}
	return p, 0, err
}

func probeNVCounter(t *tbs) error {
	_, rc, err := nvReadPublic(t, probeNVIndex)
	if err != nil {
		return err
	}
	if rc == 0 {
		return fmt.Errorf("index 0x%08X already exists: not touching it (run -cleanup if it is a probe leftover)", probeNVIndex)
	}
	if !isHandleMissing(rc) {
		return fmt.Errorf("unexpected NV_ReadPublic result 0x%X", rc)
	}
	fmt.Printf("  attributes requested: 0x%08X (COUNTER|AUTHREAD|AUTHWRITE|NO_DA), empty authValue, no policy\n", uint32(nvProbeAttrs))
	resp, err := t.submit("NV_DefineSpace", command(ccNVDefineSpace, []uint32{rhOwner}, true, nvDefineParams(probeNVIndex)), 0)
	if err != nil || resp.rc != 0 {
		return errors.New("NV_DefineSpace failed (see rc above)")
	}
	// Defined by this run: register the undefine (guarded by a public-area check).
	undefine := undo.push(fmt.Sprintf("NV_UndefineSpace 0x%08X", probeNVIndex), func() { undefineIfOurs(t) })
	defer undefine()

	var values []uint64
	for i := 0; i < 2; i++ {
		resp, err = t.submit("NV_Increment", command(ccNVIncrement, []uint32{probeNVIndex, probeNVIndex}, true, nil), 0)
		if err != nil || resp.rc != 0 {
			return errors.New("NV_Increment failed")
		}
		var p buf
		p.u16(8)
		p.u16(0)
		resp, err = t.submit("NV_Read", command(ccNVRead, []uint32{probeNVIndex, probeNVIndex}, true, p), 0)
		if err != nil || resp.rc != 0 {
			return errors.New("NV_Read failed")
		}
		r := reader{p: resp.params}
		d := r.tpm2b()
		if len(d) != 8 {
			return fmt.Errorf("NV_Read returned %d bytes", len(d))
		}
		v := binary.BigEndian.Uint64(d)
		values = append(values, v)
		fmt.Printf("  counter after increment %d = %d (0x%016X)\n", i+1, v, v)
	}
	fmt.Printf("  second - first = %d (expect 1); first value shows the TPM's initial counter value\n", values[1]-values[0])
	return nil
}

// undefineIfOurs undefines the probe index only if its public area is the
// probe template. It runs only from the cleanup registered after this run's
// successful NV_DefineSpace, or from -cleanup.
func undefineIfOurs(t *tbs) {
	p, rc, err := nvReadPublic(t, probeNVIndex)
	if err != nil || rc != 0 {
		fmt.Printf("  index 0x%08X not readable (rc=0x%X err=%v): not undefining\n", probeNVIndex, rc, err)
		if !isHandleMissing(rc) {
			reportLeftover(fmt.Sprintf("NV index 0x%08X state unknown", probeNVIndex))
		}
		return
	}
	if !p.matchesProbeTemplate(probeNVIndex) {
		fmt.Printf("  index 0x%08X public area does not match the probe template: NOT undefining\n", probeNVIndex)
		leftover.Store(true)
		fmt.Println("  LEFTOVER: an index the probe does not recognise sits at the probe index; inspect it by hand")
		return
	}
	_, _ = t.submit("NV_UndefineSpace", command(ccNVUndefineSpace, []uint32{rhOwner, probeNVIndex}, true, nil), 0)
	if _, rc, _ := nvReadPublic(t, probeNVIndex); isHandleMissing(rc) {
		fmt.Printf("  index 0x%08X is gone\n", probeNVIndex)
	} else {
		reportLeftover(fmt.Sprintf("NV index 0x%08X still defined (NV_UndefineSpace may be blocked for this user)", probeNVIndex))
	}
}

func cleanupNV(t *tbs) error {
	step(fmt.Sprintf("-cleanup: probe NV index 0x%08X", probeNVIndex))
	perm, err := readProperties(t)
	if err != nil {
		return err
	}
	if perm&permOwnerAuthSet != 0 || perm&permInLockout != 0 {
		return errors.New("owner auth set or TPM in lockout: not attempting NV_UndefineSpace")
	}
	_, rc, err := nvReadPublic(t, probeNVIndex)
	if err != nil {
		return err
	}
	if isHandleMissing(rc) {
		fmt.Println("  not present: nothing to do")
		return nil
	}
	undefineIfOurs(t)
	return nil
}
