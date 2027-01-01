package agent

import (
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestRunAsWindowsReasons(t *testing.T) {
	var ee *ExecError
	if _, err := resolveUser("no-such-user-imas"); !errors.As(err, &ee) || ee.Reason != ReasonInvalidUser {
		t.Fatalf("%v", err)
	}
	// A group, and an empty name, are not accounts to run as.
	for _, n := range []string{"Administrators", ""} {
		if _, err := resolveUser(n); !errors.As(err, &ee) || ee.Reason != ReasonInvalidUser {
			t.Fatalf("%q: %v", n, err)
		}
	}
	// The agent's own account needs no switch.
	own, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	account, domain, _, err := own.User.Sid.LookupAccount("")
	if err != nil {
		t.Fatal(err)
	}
	if sw, err := resolveUser(domain + `\` + account); sw != nil || err != nil {
		t.Fatalf("own account: %v %v", sw, err)
	}
}

// The job directory of a switched job is the account's and LocalSystem's alone,
// whatever the parent allowed.
func TestRestrictDir(t *testing.T) {
	dir := t.TempDir()
	guest, _, _, err := windows.LookupSID("", "Guest")
	if err != nil {
		t.Skip("no Guest account to name in the list: ", err)
	}
	if err := restrictDir(dir, guest); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, _ := sd.Control()
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the list inherits from the parent")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		t.Fatalf("no list: %v", err)
	}
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	var sawGuest, sawSystem bool
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sawGuest = sawGuest || sid.Equals(guest)
		sawSystem = sawSystem || sid.Equals(system)
		// Windows may write an entry once for the directory and once for what
		// it contains; every one must still be one of the two.
		if !sid.Equals(guest) && !sid.Equals(system) {
			t.Errorf("entry %d is for %s", i, sid)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("entry %d is not an allow", i)
		}
	}
	if !sawGuest || !sawSystem {
		t.Errorf("guest %v system %v", sawGuest, sawSystem)
	}
}
