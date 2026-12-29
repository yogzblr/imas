package agent

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Rights that let a principal read or change the file or its permissions.
const riskyRights = 0x1 | // FILE_READ_DATA
	0x2 | 0x4 | // FILE_WRITE_DATA, FILE_APPEND_DATA
	0x10000 | 0x40000 | 0x80000 | // DELETE, WRITE_DAC, WRITE_OWNER
	0x80000000 | 0x40000000 | 0x10000000 // GENERIC_READ, GENERIC_WRITE, GENERIC_ALL

// checkPrivate refuses an agent.json that anyone other than its owner, the
// Administrators group and SYSTEM can read or change. A missing access list
// (everyone has full access) is refused too.
func checkPrivate(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading its access list: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: reading its owner: %v", path, err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("%s holds private keys and has no access list: restrict it to its owner, Administrators and SYSTEM", path)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask&riskyRights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(owner) || sid.Equals(admins) || sid.Equals(system) {
			continue
		}
		return fmt.Errorf("%s holds private keys: %s can access it; restrict it to its owner, Administrators and SYSTEM", path, sid.String())
	}
	return nil
}
