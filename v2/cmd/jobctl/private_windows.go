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

// setAccess gives path an access list of its own. Run by an administrator, it
// leaves the files to Administrators and SYSTEM only, and makes Administrators
// the owner, so that a service running as SYSTEM accepts them. That holds too
// where new files belong to the user's own account, as under Git Bash.
func setAccess(path, inherit string) error {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	// False without elevation: the group is then for denying only.
	elevated, err := windows.Token(0).IsMember(admins)
	if err != nil {
		return fmt.Errorf("%s: reading the process token: %w", path, err)
	}
	// P: nothing is inherited from the folder.
	ace := func(sid string) string { return "(A;" + inherit + ";FA;;;" + sid + ")" }
	sddl := "D:P" + ace("BA") + ace("SY")
	if !elevated {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return fmt.Errorf("%s: reading its owner: %w", path, err)
		}
		owner, _, err := sd.Owner()
		if err != nil {
			return fmt.Errorf("%s: reading its owner: %w", path, err)
		}
		sddl += ace(owner.String())
	}
	want, err := windows.SecurityDescriptorFromString(sddl)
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
	if !elevated {
		return nil
	}
	err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, admins, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("%s: making Administrators its owner: %w", path, err)
	}
	return nil
}
