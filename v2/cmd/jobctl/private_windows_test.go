package main

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/yogzblr/imas/v2/internal/agent"
)

// A folder that every user can read, as most folders outside a profile are.
// The agent must still accept what init writes there.
func TestInitInAFolderUsersCanRead(t *testing.T) {
	open, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)(A;OICI;FR;;;BU)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := open.DACL()
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(t.TempDir(), "open")
	must(t, "init", "-dir", parent) // creates it
	if err := windows.SetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	inner := filepath.Join(parent, "demo")
	must(t, "init", "-dir", inner)
	if _, err := agent.LoadConfig(filepath.Join(inner, "agent.json")); err != nil {
		t.Fatal(err)
	}
}
