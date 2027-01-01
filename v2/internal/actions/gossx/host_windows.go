package gossx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type winHost struct{}

func newHost() host { return winHost{} }

// openService returns found false for a service that does not exist. Only the
// right to connect and the one right asked for are requested.
func openService(name string, access uint32) (handle windows.Handle, found bool, err error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, false, fmt.Errorf("service control manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	s, err := windows.OpenService(m, p, access)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return s, true, nil
}

// notFound turns "not found, no error" into errNoService.
func notFound(err error) error {
	if err == nil {
		return errNoService
	}
	return err
}

func (winHost) serviceRunning(name string) (bool, error) {
	s, found, err := openService(name, windows.SERVICE_QUERY_STATUS)
	if !found {
		return false, notFound(err)
	}
	defer windows.CloseServiceHandle(s)
	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &status); err != nil {
		return false, err
	}
	return status.CurrentState == windows.SERVICE_RUNNING, nil
}

// serviceEnabled: the service starts without being asked to. Delayed start is
// an automatic start; boot and system start are a driver's.
func (winHost) serviceEnabled(name string) (bool, error) {
	s, found, err := openService(name, windows.SERVICE_QUERY_CONFIG)
	if !found {
		return false, notFound(err)
	}
	defer windows.CloseServiceHandle(s)
	var needed uint32
	err = windows.QueryServiceConfig(s, nil, 0, &needed)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return false, fmt.Errorf("configuration size: %w", err)
	}
	buf := make([]uint64, (needed+7)/8) // aligned for the struct
	config := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if err := windows.QueryServiceConfig(s, config, needed, &needed); err != nil {
		return false, err
	}
	switch config.StartType {
	case windows.SERVICE_AUTO_START, windows.SERVICE_BOOT_START, windows.SERVICE_SYSTEM_START:
		return true, nil
	}
	return false, nil
}

const uninstallKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// packages lists the machine's Uninstall entries in both registry views.
func (winHost) packages() ([]installedPackage, error) {
	var all []installedPackage
	var failed error
	fail := func(what string, err error) {
		if failed == nil {
			failed = fmt.Errorf("%s: %w", what, err)
		}
	}
	for _, view := range []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallKey, registry.ENUMERATE_SUB_KEYS|view)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			fail("the Uninstall key", err)
			continue
		}
		names, err := root.ReadSubKeyNames(-1)
		if err != nil {
			fail("the Uninstall key", err)
		}
		for _, sub := range names {
			k, err := registry.OpenKey(root, sub, registry.QUERY_VALUE|view)
			if errors.Is(err, registry.ErrNotExist) {
				continue // removed since it was listed
			}
			if err != nil {
				fail("entry "+sub, err)
				continue
			}
			name, _, err := k.GetStringValue("DisplayName")
			switch {
			case err == nil:
				version, _, err := k.GetStringValue("DisplayVersion")
				if err != nil && !errors.Is(err, registry.ErrNotExist) && !errors.Is(err, registry.ErrUnexpectedType) {
					fail("entry "+sub, err)
				}
				all = append(all, installedPackage{name: name, version: version})
			case !errors.Is(err, registry.ErrNotExist) && !errors.Is(err, registry.ErrUnexpectedType):
				fail("entry "+sub, err)
			}
			k.Close()
		}
		root.Close()
	}
	return all, failed
}

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	getExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

// TCP_TABLE_OWNER_PID_LISTENER and UDP_TABLE_OWNER_PID. The IPv6 tables have no
// basic class.
const (
	tcpListeners = 3
	udpSockets   = 1
)

func (winHost) listeners(network string) (map[uint16][]string, error) {
	proc, class := getExtendedTCPTable, uintptr(tcpListeners)
	if strings.HasPrefix(network, "udp") {
		proc, class = getExtendedUDPTable, udpSockets
	}
	family := uintptr(windows.AF_INET)
	if strings.HasSuffix(network, "6") {
		family = windows.AF_INET6
	}
	if err := proc.Find(); err != nil {
		return nil, err
	}
	size := uint32(16 << 10)
	// The table can grow between the call that sizes it and the next.
	for range 10 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		switch windows.Errno(r) {
		case windows.ERROR_SUCCESS:
			return parseTable(network, buf)
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, errors.New("the port table kept growing")
}

// The scripts are fixed. No name from a gossfile reaches PowerShell: every
// feature is listed, and the names are matched here.
//
// A server's names are the ones Get-WindowsFeature uses, and only ServerManager
// has them (Win32_ServerFeature gives numbers and display names). A client has
// no ServerManager. Win32_OptionalFeature lists its optional features by name
// and, unlike Get-WindowsOptionalFeature, needs no elevation.
const (
	scriptStart = `$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; try { `
	scriptEnd   = ` | ForEach-Object { $_.Name + [char]9 + $_.InstallState } } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }`

	serverScript = scriptStart + `Import-Module (Join-Path $PSHOME 'Modules\ServerManager\ServerManager.psd1'); Get-WindowsFeature` + scriptEnd
	clientScript = scriptStart + `Import-Module (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1'); Get-CimInstance -ClassName Win32_OptionalFeature` + scriptEnd
)

const workstation = 1 // VER_NT_WORKSTATION

func (winHost) features(ctx context.Context) (map[string]featureState, error) {
	server := windows.RtlGetVersion().ProductType != workstation
	script := clientScript
	if server {
		script = serverScript
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	home := system + `\WindowsPowerShell\v1.0`
	cmd := exec.CommandContext(ctx, home+`\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", script)
	// Windows PowerShell's own modules: an inherited PSModulePath can name
	// PowerShell 7's, or someone else's.
	cmd.Env = append(os.Environ(), "PSModulePath="+home+`\Modules`)
	cmd.WaitDelay = time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("timed out")
		}
		reason := strings.TrimSpace(errOut.String())
		if len(reason) > 300 {
			reason = reason[:300]
		}
		return nil, fmt.Errorf("powershell: %w: %s", err, reason)
	}
	return parseFeatureList(out.String(), server)
}

var roots = map[string]registry.Key{
	"HKLM": registry.LOCAL_MACHINE,
	"HKCR": registry.CLASSES_ROOT,
	"HKU":  registry.USERS,
	"HKCC": registry.CURRENT_CONFIG,
}

func (winHost) registryKey(hive, path string, view int) (registryKey, error) {
	access := uint32(registry.QUERY_VALUE | registry.WOW64_64KEY)
	if view == 32 {
		access = registry.QUERY_VALUE | registry.WOW64_32KEY
	}
	root, ok := roots[hive]
	if !ok {
		return nil, fmt.Errorf("unknown hive %q", hive)
	}
	k, err := registry.OpenKey(root, path, access)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return winKey{k}, nil
}

type winKey struct{ k registry.Key }

func (k winKey) close() { k.k.Close() }

func (k winKey) value(name string) (uint32, []byte, bool, error) {
	buf := make([]byte, 256)
	for range 10 {
		n, typ, err := k.k.GetValue(name, buf)
		switch {
		case err == nil:
			return typ, buf[:n], true, nil
		case errors.Is(err, registry.ErrNotExist):
			return 0, nil, false, nil
		case errors.Is(err, registry.ErrShortBuffer) && n <= 16<<20:
			buf = make([]byte, max(n, 2*len(buf)))
		default:
			return 0, nil, false, err
		}
	}
	return 0, nil, false, errors.New("the value kept growing")
}
