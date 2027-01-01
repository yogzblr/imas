package agent

// run_as on Windows.
//
// How the account's logon is obtained: the agent never holds or is given a
// password. The service runs as LocalSystem, which has SeTcbPrivilege, and asks
// the Local Security Authority for a Service-for-User (S4U, MSV1_0) logon of
// the named local or domain account. That gives a token for the account without
// any credential; the token has no network credentials (it cannot reach other
// machines as that account). The child is created with that token
// (CreateProcessAsUser) inside the job's Job Object. Without SeTcbPrivilege
// (the agent run by hand, or as a plain administrator) no logon can be made and
// the job fails with user_switch_failed. A disabled, locked or expired account,
// or one without the "access this computer from the network" right, fails the
// same way. A name that is not a user account is invalid_user. Nothing ever
// falls back to the agent's own rights.

import (
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// winUser is what a switch to an account holds.
type winUser struct {
	sid   *windows.SID
	token windows.Token // a primary token for the account; closed by closeUser
}

func winOf(sw *userSwitch) *winUser {
	if sw == nil {
		return nil
	}
	w, _ := sw.plat.(*winUser)
	return w
}

// closeUser releases what resolveUser made.
func closeUser(sw *userSwitch) {
	if w := winOf(sw); w != nil && w.token != 0 {
		w.token.Close()
		w.token = 0
	}
}

func userErr(reason, format string, a ...any) error {
	return &ExecError{Reason: reason, Err: fmt.Errorf(format, a...)}
}

// resolveUser looks the account up and logs it on. It returns nil when the job
// already runs as that account.
func resolveUser(name string) (*userSwitch, error) {
	if name == "" || len(name) > 256 || strings.ContainsAny(name, "\x00") {
		return nil, userErr(ReasonInvalidUser, "run_as: no such user")
	}
	sid, _, accType, err := windows.LookupSID("", name)
	if err != nil {
		return nil, userErr(ReasonInvalidUser, "run_as: no such user (%v)", err)
	}
	if accType != windows.SidTypeUser {
		return nil, userErr(ReasonInvalidUser, "run_as: no such user (not a user account)")
	}
	own, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, userErr(ReasonUserSwitchFailed, "run_as: own account: %v", err)
	}
	if windows.EqualSid(sid, own.User.Sid) {
		return nil, nil
	}
	// The canonical names, for the logon and the log.
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return nil, userErr(ReasonInvalidUser, "run_as: no such user")
	}
	token, err := s4uToken(account, domain)
	if err != nil {
		return nil, userErr(ReasonUserSwitchFailed, "run_as: logon of the account failed: %v", err)
	}
	// The SID is copied: the one LookupSID returned is valid as long as it lives
	// in Go memory, which it does.
	return &userSwitch{name: account, plat: &winUser{sid: sid, token: token}}, nil
}

// giveDir makes the job directory the account's: a protected access list of
// the account and LocalSystem (the agent), both full control and inherited, so
// that nobody else can read it. Without a switch the directory is left as it is.
func giveDir(dir string, sw *userSwitch) error {
	w := winOf(sw)
	if w == nil {
		return nil
	}
	return restrictDir(dir, w.sid)
}

func restrictDir(dir string, account *windows.SID) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	entry := func(sid *windows.SID) windows.EXPLICIT_ACCESS {
		return windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		}
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry(account), entry(system)}, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

// The Local Security Authority calls. x/sys has none of them.

var (
	secur32                       = windows.NewLazySystemDLL("secur32.dll")
	procLsaRegisterLogonProcess   = secur32.NewProc("LsaRegisterLogonProcess")
	procLsaDeregisterLogonProcess = secur32.NewProc("LsaDeregisterLogonProcess")
	procLsaLookupAuthPackage      = secur32.NewProc("LsaLookupAuthenticationPackage")
	procLsaLogonUser              = secur32.NewProc("LsaLogonUser")
	procLsaFreeReturnBuffer       = secur32.NewProc("LsaFreeReturnBuffer")
	advapi32                      = windows.NewLazySystemDLL("advapi32.dll")
	procAllocateLocallyUniqueId   = advapi32.NewProc("AllocateLocallyUniqueId")
	procLsaNtStatusToWinError     = advapi32.NewProc("LsaNtStatusToWinError")
	lsaMu                         sync.Mutex // one logon at a time; they are rare
)

const (
	msv1_0_S4ULogon   = 12 // MSV1_0_LOGON_SUBMIT_TYPE MsV1_0S4ULogon
	logonTypeNetwork  = 3
	msv1_0PackageName = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"
)

type lsaString struct { // LSA_STRING (ANSI)
	length, maximumLength uint16
	buffer                *byte
}

func newLsaString(s string) (lsaString, []byte) {
	b := append([]byte(s), 0)
	return lsaString{length: uint16(len(s)), maximumLength: uint16(len(b)), buffer: &b[0]}, b
}

type tokenSource struct {
	name [8]byte
	id   windows.LUID
}

type quotaLimits struct {
	pagedPoolLimit, nonPagedPoolLimit, minimumWorkingSetSize, maximumWorkingSetSize, pagefileLimit uintptr
	timeLimit                                                                                      int64
}

// s4uLogon is MSV1_0_S4U_LOGON; the two strings follow it in the same block.
type s4uLogon struct {
	messageType uint32
	flags       uint32
	upn         windows.NTUnicodeString
	domain      windows.NTUnicodeString
}

func ntError(status uintptr) error {
	if status == 0 {
		return nil
	}
	code, _, _ := procLsaNtStatusToWinError.Call(status)
	return fmt.Errorf("NTSTATUS %#x: %w", uint32(status), windows.Errno(code))
}

// s4uToken logs the account on with no credential and returns a primary token.
func s4uToken(account, domain string) (windows.Token, error) {
	lsaMu.Lock()
	defer lsaMu.Unlock()

	// A trusted connection, which needs SeTcbPrivilege. Without it the logon
	// would yield only an identification token, which cannot start a process.
	proc, procBytes := newLsaString("imas-agent")
	var h windows.Handle
	var mode uint32
	if r, _, _ := procLsaRegisterLogonProcess.Call(uintptr(unsafe.Pointer(&proc)), uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&mode))); r != 0 {
		return 0, fmt.Errorf("the agent cannot register a logon process (it must run as LocalSystem): %w", ntError(r))
	}
	_ = procBytes
	defer procLsaDeregisterLogonProcess.Call(uintptr(h))

	pkgName, pkgBytes := newLsaString(msv1_0PackageName)
	var pkg uint32
	if r, _, _ := procLsaLookupAuthPackage.Call(uintptr(h), uintptr(unsafe.Pointer(&pkgName)), uintptr(unsafe.Pointer(&pkg))); r != 0 {
		return 0, fmt.Errorf("authentication package: %w", ntError(r))
	}
	_ = pkgBytes

	upn, err := windows.UTF16FromString(account)
	if err != nil {
		return 0, err
	}
	dom, err := windows.UTF16FromString(domain)
	if err != nil {
		return 0, err
	}
	upn, dom = upn[:len(upn)-1], dom[:len(dom)-1] // without the terminating zero
	// One block: the structure, then both strings. The pointers are absolute,
	// as LsaLogonUser takes them from a caller in the same machine.
	headSize := unsafe.Sizeof(s4uLogon{})
	block := make([]byte, int(headSize)+2*len(upn)+2*len(dom))
	head := (*s4uLogon)(unsafe.Pointer(&block[0]))
	head.messageType = msv1_0_S4ULogon
	if len(upn) > 0 {
		p := (*uint16)(unsafe.Pointer(&block[headSize]))
		copy(unsafe.Slice(p, len(upn)), upn)
		head.upn = windows.NTUnicodeString{Length: uint16(2 * len(upn)), MaximumLength: uint16(2 * len(upn)), Buffer: p}
	}
	if len(dom) > 0 {
		p := (*uint16)(unsafe.Pointer(&block[int(headSize)+2*len(upn)]))
		copy(unsafe.Slice(p, len(dom)), dom)
		head.domain = windows.NTUnicodeString{Length: uint16(2 * len(dom)), MaximumLength: uint16(2 * len(dom)), Buffer: p}
	}

	origin, originBytes := newLsaString("imas-agent")
	_ = originBytes
	var src tokenSource
	copy(src.name[:], "imas")
	if r, _, e := procAllocateLocallyUniqueId.Call(uintptr(unsafe.Pointer(&src.id))); r == 0 {
		return 0, fmt.Errorf("AllocateLocallyUniqueId: %w", e)
	}

	var (
		profile    uintptr
		profileLen uint32
		logonID    windows.LUID
		tok        windows.Handle
		quotas     quotaLimits
		sub        int32
	)
	r, _, _ := procLsaLogonUser.Call(uintptr(h), uintptr(unsafe.Pointer(&origin)), logonTypeNetwork, uintptr(pkg),
		uintptr(unsafe.Pointer(&block[0])), uintptr(len(block)), 0, uintptr(unsafe.Pointer(&src)),
		uintptr(unsafe.Pointer(&profile)), uintptr(unsafe.Pointer(&profileLen)), uintptr(unsafe.Pointer(&logonID)),
		uintptr(unsafe.Pointer(&tok)), uintptr(unsafe.Pointer(&quotas)), uintptr(unsafe.Pointer(&sub)))
	if profile != 0 {
		procLsaFreeReturnBuffer.Call(profile)
	}
	if r != 0 {
		err := ntError(r)
		if sub != 0 {
			err = fmt.Errorf("%w (substatus %#x)", err, uint32(sub))
		}
		return 0, err
	}
	defer windows.CloseHandle(tok)

	// A logon with no password is an impersonation token for a network logon:
	// make it a primary one, which a new process can be given.
	var primary windows.Token
	if err := windows.DuplicateTokenEx(windows.Token(tok), windows.MAXIMUM_ALLOWED, nil,
		windows.SecurityImpersonation, windows.TokenPrimary, &primary); err != nil {
		return 0, fmt.Errorf("primary token: %w", err)
	}
	return primary, nil
}
