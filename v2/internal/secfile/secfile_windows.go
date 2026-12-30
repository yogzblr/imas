package secfile

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Access rights.
const (
	readData    = 0x1
	writeData   = 0x2 // in a folder: add a file
	appendData  = 0x4 // in a folder: add a folder
	deleteChild = 0x40
	deleteSelf  = 0x10000
	writeDAC    = 0x40000
	writeOwner  = 0x80000
	genericAll  = 0x10000000
	genericW    = 0x40000000
	genericR    = 0x80000000

	// inheritOnly marks an entry that applies to children, not to the object.
	inheritOnly = 0x8

	writeFile = writeData | appendData | deleteSelf | writeDAC | writeOwner | genericW | genericAll
	readFile  = readData | genericR
	// The folder that holds the file: nobody else may add to it or change it.
	writeDir = writeFile | deleteChild
	// A folder further up: nobody else may replace what is below it.
	replaceInDir = deleteChild | deleteSelf | writeDAC | writeOwner | genericAll
)

const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// trusted is Administrators, SYSTEM, TrustedInstaller and the account this
// process runs as.
func trusted() (func(*windows.SID) bool, error) {
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	installer, err := windows.StringToSid(trustedInstaller)
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return func(sid *windows.SID) bool {
		return sid.Equals(admins) || sid.Equals(system) || sid.Equals(installer) || sid.Equals(user.User.Sid)
	}, nil
}

// inspect refuses a path whose owner is not trusted, that has no access list,
// or that grants one of the rights to someone who is not trusted.
func inspect(path string, rights uint32) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: reading its access list: %w", path, err)
	}
	ok, err := trusted()
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%s: reading its owner: %v", path, err)
	}
	if !ok(owner) {
		return fmt.Errorf("%s is owned by %s, not by Administrators, SYSTEM or the account this runs as", path, owner.String())
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("%s has no access list: restrict it to Administrators and SYSTEM", path)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&inheritOnly != 0 || uint32(ace.Mask)&rights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		// OWNER RIGHTS speaks of the owner, who was checked above.
		if ok(sid) || sid.String() == "S-1-3-4" {
			continue
		}
		return fmt.Errorf("%s: %s has access to it; restrict it to Administrators and SYSTEM", path, sid.String())
	}
	return nil
}

func checkFile(path string, secret bool) error {
	rights := uint32(writeFile)
	if secret {
		rights |= readFile
	}
	return inspect(path, rights)
}

func checkDir(path string, direct bool) error {
	rights := uint32(replaceInDir)
	if direct {
		rights = writeDir
	}
	if filepath.Dir(path) == path {
		rights &^= deleteSelf // a drive's root cannot be removed
	}
	return inspect(path, rights)
}
