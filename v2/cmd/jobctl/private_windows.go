package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// restrict limits a key file to its owner, Administrators and SYSTEM. A new
// file otherwise inherits its folder's access list, which outside a profile or
// temporary folder lets every user read it, and the agent refuses such a file.
func restrict(path string) error { return setAccess(path, "") }

// restrictDir does the same for the folder init writes to, and what is made in
// it later.
func restrictDir(path string) error { return setAccess(path, "OICI") }

// setAccess gives path an access list of its own, and Administrators as its
// owner where the process may set that, so that a service running as SYSTEM
// accepts it.
func setAccess(path, inherit string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading its owner: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("%s: reading its owner: %w", path, err)
	}
	// P: nothing is inherited from the folder.
	ace := func(sid string) string { return "(A;" + inherit + ";FA;;;" + sid + ")" }
	want, err := windows.SecurityDescriptorFromString("D:P" + ace("BA") + ace("SY") + ace(owner.String()))
	if err != nil {
		return err
	}
	dacl, _, err := want.DACL()
	if err != nil {
		return err
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	if err != nil {
		return fmt.Errorf("%s: restricting it: %w", path, err)
	}
	// Only an elevated process may; otherwise the owner stays.
	if admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid); err == nil {
		_ = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
	}
	return nil
}
