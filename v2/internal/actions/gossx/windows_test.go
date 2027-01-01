package gossx

// The Windows rules with a made up host, so that they run on every OS. The real
// queries are tested in host_windows_test.go.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf16"

	"github.com/goss-org/goss/util"

	"github.com/yogzblr/imas/v2/internal/secret"
)

var errDenied = errors.New("access is denied")

type fakeHost struct {
	services     map[string][2]bool // running, enabled
	pkgs         []installedPackage
	ports        map[string]map[uint16][]string
	feats        map[string]featureState
	keys         map[string]fakeKey
	err          error // returned by every query
	pkgErr       error
	featureCalls atomic.Int32
}

func (h *fakeHost) serviceRunning(n string) (bool, error) {
	if _, ok := h.services[n]; !ok && h.err == nil {
		return false, errNoService
	}
	return h.services[n][0], h.err
}
func (h *fakeHost) serviceEnabled(n string) (bool, error) {
	if _, ok := h.services[n]; !ok && h.err == nil {
		return false, errNoService
	}
	return h.services[n][1], h.err
}
func (h *fakeHost) packages() ([]installedPackage, error) {
	return h.pkgs, errors.Join(h.err, h.pkgErr)
}
func (h *fakeHost) listeners(n string) (map[uint16][]string, error) { return h.ports[n], h.err }
func (h *fakeHost) features(context.Context) (map[string]featureState, error) {
	h.featureCalls.Add(1)
	return h.feats, h.err
}
func (h *fakeHost) registryKey(hive, path string, view int) (registryKey, error) {
	if h.err != nil {
		return nil, h.err
	}
	if view == 32 {
		path = `32:` + path
	}
	if k, ok := h.keys[hive+`\`+path]; ok {
		return k, nil
	}
	return nil, nil
}

type fakeValue struct {
	typ  uint32
	data []byte
	err  error
}

type fakeKey map[string]fakeValue

func (k fakeKey) close() {}
func (k fakeKey) value(n string) (uint32, []byte, bool, error) {
	v, ok := k[n]
	return v.typ, v.data, ok && v.err == nil, v.err
}

func sz(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func newFake() *fakeHost {
	return &fakeHost{
		services: map[string][2]bool{"Up": {true, true}},
		pkgs:     []installedPackage{{"Tool", "1.2.3"}, {"Tool", "2.0.0"}},
		ports:    map[string]map[uint16][]string{"tcp": {80: {"0.0.0.0"}}, "udp6": {53: {"::"}}},
		feats:    map[string]featureState{"web-server": {installed: true}, "dns": {}, "odd": {err: errors.New("pending")}},
		keys: map[string]fakeKey{
			`HKLM\SOFTWARE\Test`: {
				"Str":    {typ: 1, data: sz("hello")},
				"Num":    {typ: 4, data: []byte{7, 0, 0, 0}},
				"Multi":  {typ: 7, data: sz("a\x00b\x00")},
				"Big":    {typ: 11, data: []byte{0, 0, 0, 0, 1, 0, 0, 0}},
				"Bin":    {typ: 3, data: []byte{0xab, 1}},
				"":       {typ: 1, data: sz("dflt")},
				"Locked": {err: errDenied},
			},
			`HKLM\32:SOFTWARE\Test`: {},
		},
	}
}

// onWindows runs a gossfile through the Windows path.
func onWindows(t *testing.T, h host, file, vars string) (Result, summary, error) {
	t.Helper()
	spec := filepath.Join(t.TempDir(), "goss.yaml")
	if err := os.WriteFile(spec, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := util.NewConfig(util.WithSpecFile(spec))
	if err != nil {
		t.Fatal(err)
	}
	cfg.VarsInline = vars
	var m secret.Masker
	var v map[string]any
	if vars != "" {
		if err := json.Unmarshal([]byte(vars), &v); err != nil {
			t.Fatal(err)
		}
		collect(&m, v)
	}
	var s summary
	res, err := validateWindows(context.Background(), cfg, h, &m)
	if err == nil {
		if err := json.Unmarshal(res.Report, &s); err != nil {
			t.Fatalf("report: %v\n%s", err, res.Report)
		}
	}
	return res, s, err
}

// one builds a gossfile of one resource.
func one(typ, id, body string) string {
	return typ + ":\n  " + quote(id) + ":\n    " + strings.ReplaceAll(body, "\n", "\n    ") + "\n"
}

func expect(t *testing.T, h host, pass bool, file string) {
	t.Helper()
	res, s, err := onWindows(t, h, file, "")
	if err != nil {
		t.Errorf("%s: %v", file, err)
		return
	}
	if res.Passed != pass || s.Summary.Tests == 0 {
		t.Errorf("passed = %v, want %v\n%s%s", res.Passed, pass, file, res.Report)
	}
}

const testKey = `HKLM\SOFTWARE\Test`

func value(name, attrs string) string {
	return one("registry", testKey, "exists: true\nvalues:\n  '"+name+"': {"+attrs+"}")
}

func TestWindowsChecks(t *testing.T) {
	for _, c := range []struct {
		pass bool
		file string
	}{
		{true, one("service", "Up", "running: true\nenabled: true")},
		{false, one("service", "Up", "running: false")},
		{false, one("service", "Up", "enabled: false")},
		{false, one("service", "Absent", "running: false\nenabled: false")},
		{false, one("service", "Absent", "running: false")},
		{false, one("service", "Absent", "enabled: false")},
		{false, one("service", "Absent", "running: true")},
		{true, "service:\n  alias:\n    name: Up\n    running: true\n"},

		{true, one("package", "tool", "installed: true\nversions: [1.2.3]")},
		{true, one("package", "Tool", "installed: true\nversions: {consist-of: [1.2.3, 2.0.0]}")},
		{false, one("package", "Tool", "installed: false")},
		{false, one("package", "Tool", "installed: true\nversions: [3.0]")},
		{true, one("package", "Absent", "installed: false")},

		{true, one("port", "tcp:80", "listening: true\nip: [0.0.0.0]")},
		{true, one("port", "80", "listening: true")},
		{true, one("port", "udp6:53", "listening: true\nip: ['::']")},
		{false, one("port", "tcp:80", "listening: false")},
		{true, one("port", "tcp:81", "listening: false")},
		{true, one("port", "tcp6:80", "listening: false")},

		{true, one("windows-feature", "Web-Server", "installed: true")},
		{true, one("windows-feature", "DNS", "installed: false")},
		{false, one("windows-feature", "Web-Server", "installed: false")},
		{false, one("windows-feature", "DNS", "installed: true")},

		{true, one("registry", testKey, "exists: true")},
		{true, one("registry", `HKEY_LOCAL_MACHINE\SOFTWARE\Test\`, "exists: true")},
		{false, one("registry", testKey, "exists: false")},
		{true, one("registry", testKey+"Not", "exists: false\nvalues:\n  Str: {data: x}")},
		{false, one("registry", testKey+"Not", "exists: true")},
		{true, value("Str", "type: REG_SZ, data: hello")},
		{true, value("Str", "data: {match-regexp: ^hel}")},
		{false, value("Str", "data: nope")},
		{false, value("Str", "type: REG_DWORD")},
		{false, value("Str", "exists: false")},
		{true, value("Num", "type: REG_DWORD, data: 7")},
		{true, value("Num", "data: {gt: 5}")},
		{true, value("Multi", "type: REG_MULTI_SZ, data: [a, b]")},
		{true, value("Big", "data: 4294967296")},
		{true, value("Bin", "data: ab01")},
		{true, value("", "data: dflt")},
		{true, value("Gone", "exists: false, data: x")},
		{false, value("Gone", "exists: true")},
		// A value that is not there has no data to compare, even negated.
		{false, value("Gone", "data: {not: hello}")},
		{true, one("registry", testKey, "view: 32\nexists: true\nvalues:\n  Str: {exists: false}")},
		{true, one("registry", testKey, "exists: false\nskip: true")},
	} {
		expect(t, newFake(), c.pass, c.file)
	}
}

// What cannot be read never passes, whatever is asserted.
func TestWindowsUnreadable(t *testing.T) {
	broken := newFake()
	broken.err = errDenied
	for _, want := range []string{"true", "false"} {
		for _, file := range []string{
			one("service", "Up", "running: "+want),
			one("service", "Up", "enabled: "+want),
			one("package", "Absent", "installed: "+want),
			one("port", "tcp:81", "listening: "+want),
			one("windows-feature", "DNS", "installed: "+want),
			one("registry", testKey, "exists: "+want),
		} {
			expect(t, broken, false, file)
		}
		// Unknown names and ports.
		for _, file := range []string{
			one("service", `no\such`, "running: "+want),
			one("windows-feature", "No-Such", "installed: "+want),
			one("windows-feature", "Odd", "installed: "+want),
			one("port", "sctp:80", "listening: "+want),
			one("port", "tcp:http", "listening: "+want),
			one("port", "tcp:70000", "listening: "+want),
		} {
			expect(t, newFake(), false, file)
		}
	}
	expect(t, newFake(), false, value("Locked", "exists: false"))
	expect(t, newFake(), false, value("Locked", "data: {not: x}"))

	// A list with a part missing shows what it found, and nothing about what it
	// did not.
	partial := newFake()
	partial.pkgErr = errDenied
	expect(t, partial, true, one("package", "Tool", "installed: true"))
	expect(t, partial, false, one("package", "Tool", "installed: false"))
	expect(t, partial, false, one("package", "Absent", "installed: false"))
	expect(t, partial, false, one("package", "Tool", "installed: true\nversions: {not: {contain-element: '9'}}"))

	_, s, _ := onWindows(t, broken, one("registry", testKey, "exists: false"), "")
	if len(s.Results) != 1 || s.Results[0].Type != "Registry" {
		t.Errorf("results: %+v", s.Results)
	}
}

func TestWindowsReport(t *testing.T) {
	h := newFake()
	file := `
matching:
  m: {content: 1, matches: 1}
windows-feature:
  Web-Server: {installed: true, title: web, meta: {owner: ops}}
  DNS: {installed: false}
registry:
  'HKLM\SOFTWARE\Test':
    exists: true
    values:
      Str: {type: REG_SZ}
`
	res, s, err := onWindows(t, h, file, "")
	if err != nil || !res.Passed || s.Summary.Tests != 5 || s.Summary.Failed != 0 {
		t.Fatalf("%v %+v %s", err, s.Summary, res.Report)
	}
	if n := h.featureCalls.Load(); n != 1 {
		t.Errorf("features were queried %d times", n)
	}
	var types []string
	for _, r := range s.Results {
		types = append(types, r.Type)
	}
	if want := []string{"Matching", "Registry", "Registry", "WindowsFeature", "WindowsFeature"}; !slices.Equal(types, want) {
		t.Errorf("types %v", types)
	}
	for _, part := range []string{`"title":"web"`, `"owner":"ops"`, "hello"} {
		if got := strings.Contains(string(res.Report), part); got != (part != "hello") {
			t.Errorf("%s in report: %v\n%s", part, got, res.Report)
		}
	}
}

func TestRegistryDataIsMasked(t *testing.T) {
	h := newFake()
	h.keys[testKey]["Str"] = fakeValue{typ: 1, data: sz(`pa<ss "word" & more`)}
	vars := `{"pw":"pa<ss \"word\" & more"}`
	for _, data := range []string{"'{{ .Vars.pw }}'", "nope"} {
		res, _, err := onWindows(t, h, value("Str", "data: "+data), vars)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(res.Report), "word") || !strings.Contains(string(res.Report), secret.Mask) {
			t.Errorf("data %s: %s", data, res.Report)
		}
	}
}

func TestWindowsBadGossfiles(t *testing.T) {
	for name, file := range map[string]string{
		"runlevels":      one("service", "Up", "running: true\nrunlevels: ['3']"),
		"HKCU":           one("registry", `HKCU\Software`, "exists: false"),
		"HKCU long":      one("registry", `hkey_current_user\Software`, "exists: false"),
		"no hive":        one("registry", `SOFTWARE\Test`, "exists: false"),
		"empty part":     one("registry", `HKLM\SOFTWARE\\Test`, "exists: false"),
		"view":           one("registry", testKey, "exists: true\nview: 16"),
		"registry attr":  one("registry", testKey, "exist: false"),
		"value attr":     value("Str", "date: x"),
		"empty value":    value("Str", ""),
		"feature attr":   one("windows-feature", "DNS", "install: false"),
		"null resource":  "windows-feature:\n  DNS:\n",
		"mount":          one("mount", "/", "exists: true"),
		"kernel-param":   one("kernel-param", "a", "value: b"),
		"package attr":   one("package", "Tool", "instaled: false"),
		"no tests":       "registry: {}\n",
		"missing matter": "gossfile:\n  no-such-file.yaml: {}\n",
	} {
		if res, _, err := onWindows(t, newFake(), file, ""); err == nil {
			t.Errorf("%s: no error, passed=%v", name, res.Passed)
		}
	}
	// A missing matcher fails, as for goss's own types.
	expect(t, newFake(), false, one("registry", testKey, "title: x"))
	expect(t, newFake(), false, one("windows-feature", "DNS", "title: x"))
}

// write puts files in a folder and returns it. Includes are relative to the
// file that names them.
func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestIncludes(t *testing.T) {
	dir := write(t, map[string]string{
		"goss.yaml": "gossfile:\n  a.yaml: {}\n  skipped.yaml: {skip: true}\nwindows-feature:\n  DNS: {installed: true}\n",
		"a.yaml":    "gossfile:\n  b*.yaml: {}\n",
		// The included file wins the duplicate, as in goss.
		"b1.yaml": "windows-feature:\n  DNS: {installed: {{ .Vars.no }}}\nregistry:\n  'HKLM\\SOFTWARE\\Test': {exists: true}\nport:\n  tcp:80: {listening: true}\n",
	})
	l, err := load("windows", filepath.Join(dir, "goss.yaml"), `{"no":false}`)
	if err != nil {
		t.Fatal(err)
	}
	if l.tests() != 3 || l.features["DNS"].installed != false {
		t.Errorf("tests %d, DNS %+v", l.tests(), l.features["DNS"])
	}

	for goos, types := range map[string][]string{
		"windows": {"mount", "kernel-param"},
		"linux":   {"registry", "windows-feature"},
	} {
		for _, typ := range types {
			dir := write(t, map[string]string{
				"goss.yaml": "gossfile:\n  a.yaml: {}\n",
				"a.yaml":    "gossfile:\n  b.yaml: {}\n",
				"b.yaml":    typ + ":\n  x: {}\n",
			})
			var refused *refusedError
			if _, err := load(goos, filepath.Join(dir, "goss.yaml"), ""); !errors.As(err, &refused) || !strings.Contains(err.Error(), typ) {
				t.Errorf("%s %s: %v", goos, typ, err)
			}
		}
	}

	loop := write(t, map[string]string{"goss.yaml": "gossfile:\n  goss.yaml: {}\n"})
	if _, err := load("windows", filepath.Join(loop, "goss.yaml"), ""); err == nil || !strings.Contains(err.Error(), "max depth") {
		t.Errorf("loop: %v", err)
	}
}

// A section brought in by a merge key is not overlooked.
func TestMergeKeys(t *testing.T) {
	file := "matching:\n  m: &x\n    content: 1\n    matches: 1\n<<:\n  windows-feature:\n    DNS: {installed: true}\n"
	expect(t, newFake(), false, file)
	dir := write(t, map[string]string{"goss.yaml": file})
	var refused *refusedError
	if _, err := load("linux", filepath.Join(dir, "goss.yaml"), ""); !errors.As(err, &refused) {
		t.Errorf("linux: %v", err)
	}
}

func TestParseTable(t *testing.T) {
	for network, l := range tableLayouts {
		b := binary.LittleEndian.AppendUint32(nil, 1)
		row := make([]byte, l.row)
		binary.BigEndian.PutUint16(row[l.port:], 8080)
		want := "127.0.0.1"
		if l.addrLen == 16 {
			row[l.addr], row[l.addr+1], row[l.addr+15], want = 0xfe, 0x80, 0xab, "FE80::AB"
		} else {
			copy(row[l.addr:], []byte{127, 0, 0, 1})
		}
		got, err := parseTable(network, append(b, row...))
		if err != nil || len(got) != 1 || !slices.Equal(got[8080], []string{want}) {
			t.Errorf("%s: %v %v", network, got, err)
		}
		if _, err := parseTable(network, append(b, row[1:]...)); err == nil {
			t.Errorf("%s: a short table was read", network)
		}
	}
}

func TestParseFeatureList(t *testing.T) {
	got, err := parseFeatureList("Web-Server\tInstalled\r\nDNS\tAvailable\r\nX\tRemoved\r\nP\tInstallPending\r\n", true)
	if err != nil || !got["web-server"].installed || got["dns"].installed || got["dns"].err != nil || got["x"].err != nil || got["p"].err == nil {
		t.Errorf("server: %+v %v", got, err)
	}
	got, err = parseFeatureList("A\t1\nB\t2\nC\t3\nD\t4\n", false)
	if err != nil || !got["a"].installed || got["b"].installed || got["c"].err != nil || got["d"].err == nil {
		t.Errorf("client: %+v %v", got, err)
	}
	for _, bad := range []string{"", "WARNING: something", "\tInstalled"} {
		if _, err := parseFeatureList(bad, true); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestOwnTypesAreRefusedElsewhere(t *testing.T) {
	for _, typ := range []string{registryType, featureType} {
		if err := checkSupported("linux", typ+":\n  x: {}\n", ""); err == nil {
			t.Errorf("%s was not refused on linux", typ)
		}
		if err := checkSupported("windows", typ+":\n  x: {}\n", ""); err != nil {
			t.Errorf("%s on windows: %v", typ, err)
		}
	}
}
