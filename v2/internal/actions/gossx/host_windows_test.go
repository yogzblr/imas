package gossx

// The real queries, on Windows Server (the CI runner, elevated). The tests make
// their own Uninstall entries under HKLM and remove them.

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func passes(t *testing.T, pass bool, file string) {
	t.Helper()
	res, s := run(t, file, nil)
	if res.Passed != pass || s.Summary.Tests == 0 {
		t.Errorf("passed = %v, want %v\n%s%s", res.Passed, pass, file, res.Report)
	}
}

// failsBoth: neither the assertion nor its opposite passes, and there is a
// reason.
func failsBoth(t *testing.T, typ, id, attr, reason string) {
	t.Helper()
	for _, want := range []string{"true", "false"} {
		file := one(typ, id, attr+": "+want)
		res, _ := run(t, file, nil)
		if res.Passed || !strings.Contains(string(res.Report), reason) {
			t.Errorf("passed = %v, want a failure saying %q\n%s%s", res.Passed, reason, file, res.Report)
		}
	}
}

func TestWindowsService(t *testing.T) {
	passes(t, true, one("service", "EventLog", "running: true\nenabled: true"))
	passes(t, true, one("service", "eventlog", "running: true"))
	passes(t, false, one("service", "EventLog", "running: false"))
	passes(t, false, one("service", "EventLog", "enabled: false"))
	// A service that does not exist fails whatever the check says.
	failsBoth(t, "service", "imas-no-such-service", "running", "no such service")
	failsBoth(t, "service", "imas-no-such-service", "enabled", "no such service")
	failsBoth(t, "service", `bad\name`, "running", "not a service name")
}

// uninstallEntry makes an entry in one registry view.
func uninstallEntry(t *testing.T, view uint32, name, version string) string {
	t.Helper()
	sub := fmt.Sprintf("imas-test-%d-%d-%d", os.Getpid(), view, time.Now().UnixNano())
	path := uninstallKey + `\` + sub
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|view)
	if err != nil {
		t.Fatalf("cannot make a test entry (tests need an elevated shell): %v", err)
	}
	t.Cleanup(func() {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey, registry.QUERY_VALUE|view)
		if err != nil {
			t.Error(err)
			return
		}
		defer root.Close()
		if err := registry.DeleteKey(root, sub); err != nil {
			t.Errorf("test entry left behind: %s: %v", path, err)
		}
	})
	defer k.Close()
	if err := k.SetStringValue("DisplayName", name); err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("DisplayVersion", version); err != nil {
		t.Fatal(err)
	}
	return path
}

// setDACL replaces a key's access list. path is below HKLM.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(`MACHINE\`+path, windows.SE_REGISTRY_KEY,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPackage(t *testing.T) {
	uninstallEntry(t, registry.WOW64_64KEY, "imas test 64", "6.4.0")
	uninstallEntry(t, registry.WOW64_32KEY, "imas test 32", "3.2.0")
	for name, version := range map[string]string{"imas test 64": "6.4.0", "imas test 32": "3.2.0"} {
		passes(t, true, one("package", name, "installed: true\nversions: ['"+version+"']"))
		passes(t, false, one("package", name, "installed: false"))
		passes(t, false, one("package", name, "installed: true\nversions: ['0.0.1']"))
	}
	passes(t, true, one("package", "imas no such package", "installed: false"))
	passes(t, false, one("package", "imas no such package", "installed: true"))

	// An entry that cannot be read: nothing is known to be absent.
	locked := uninstallEntry(t, registry.WOW64_64KEY, "imas test locked", "1")
	setDACL(t, locked, "D:P(A;;SD;;;BA)") // administrators may only delete it
	for _, file := range []string{
		one("package", "imas no such package", "installed: false"),
		one("package", "imas test locked", "installed: false"),
		one("package", "imas test 64", "installed: true\nversions: ['6.4.0']"),
	} {
		res, _ := run(t, file, nil)
		if res.Passed || !strings.Contains(string(res.Report), "cannot list installed packages") {
			t.Errorf("%s%s", file, res.Report)
		}
	}
	passes(t, true, one("package", "imas test 64", "installed: true"))
}

func TestWindowsPort(t *testing.T) {
	for _, c := range []struct{ network, listen, ip string }{
		{"tcp", "127.0.0.1:0", "127.0.0.1"},
		{"tcp6", "[::1]:0", "::1"},
		{"udp", "127.0.0.1:0", "127.0.0.1"},
		{"udp6", "[::1]:0", "::1"},
	} {
		t.Run(c.network, func(t *testing.T) {
			var addr net.Addr
			if strings.HasPrefix(c.network, "tcp") {
				l, err := net.Listen(c.network, c.listen)
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				addr = l.Addr()
			} else {
				p, err := net.ListenPacket(c.network, c.listen)
				if err != nil {
					t.Fatal(err)
				}
				defer p.Close()
				addr = p.LocalAddr()
			}
			_, port, err := net.SplitHostPort(addr.String())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := strconv.Atoi(port); err != nil {
				t.Fatal(err)
			}
			id := c.network + ":" + port
			passes(t, true, one("port", id, "listening: true\nip: ['"+c.ip+"']"))
			passes(t, false, one("port", id, "listening: false"))
		})
	}
	// Nothing listens on tcp port 1 of a runner.
	passes(t, true, one("port", "tcp:1", "listening: false"))
	passes(t, false, one("port", "tcp:1", "listening: true"))
	failsBoth(t, "port", "sctp:80", "listening", "is not a port")
	failsBoth(t, "port", "tcp:http", "listening", "is not a port")
}

func TestWindowsRegistry(t *testing.T) {
	const current = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	passes(t, true, one("registry", current, "exists: true\nvalues:\n  ProductName: {type: REG_SZ, data: {contain-substring: Windows}}\n  CurrentMajorVersionNumber: {type: REG_DWORD, data: {ge: 10}}"))
	passes(t, false, one("registry", current, "exists: true\nvalues:\n  ProductName: {data: Linux}"))
	passes(t, false, one("registry", current, "exists: false"))
	passes(t, true, one("registry", `HKLM\SOFTWARE\imas-no-such-key`, "exists: false"))
	passes(t, true, one("registry", `HKCR\.txt`, "exists: true"))
	passes(t, true, one("registry", `HKU\.DEFAULT`, "exists: true"))
	passes(t, true, one("registry", `HKCC\System`, "exists: true"))

	// The two views: an entry made in one is not in the other.
	path := `HKLM\` + uninstallEntry(t, registry.WOW64_32KEY, "imas view test", "1")
	passes(t, true, one("registry", path, "view: 32\nexists: true\nvalues:\n  DisplayName: {data: imas view test}"))
	passes(t, true, one("registry", path, "exists: false"))

	// Only SYSTEM may open the security hive.
	failsBoth(t, "registry", `HKLM\SECURITY\Policy`, "exists", "cannot open the key")
}

// The runner is Windows Server: the client edition's query is not run.
func TestWindowsFeature(t *testing.T) {
	passes(t, true, one("windows-feature", "PowerShell", "installed: true"))
	passes(t, true, one("windows-feature", "powershell", "installed: true"))
	passes(t, false, one("windows-feature", "PowerShell", "installed: false"))
	failsBoth(t, "windows-feature", "imas-No-Such-Feature", "installed", "unknown feature name")
	// An optional feature's name is not a server's.
	failsBoth(t, "windows-feature", "IIS-WebServerRole", "installed", "unknown feature name")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res, err := Run(ctx, Args{Gossfile: one("windows-feature", "PowerShell", "installed: false")})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("deadline: passed=%v err=%v", res.Passed, err)
	}
}

func TestWindowsRefusedInInclude(t *testing.T) {
	// Includes are relative to the working directory the gossfile is written
	// to, which is made under TEMP.
	tmp := t.TempDir()
	t.Setenv("TMP", tmp)
	t.Setenv("TEMP", tmp)
	if err := os.WriteFile(tmp+`\inc.yaml`, []byte("mount:\n  x: {exists: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Run(context.Background(), Args{Gossfile: "gossfile:\n  ../inc.yaml: {}\n"})
	if err == nil || !strings.Contains(err.Error(), "not supported on windows") {
		t.Errorf("err = %v", err)
	}
}
