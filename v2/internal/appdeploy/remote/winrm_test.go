package remote

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWinRMNormalize(t *testing.T) {
	base := func() winrmArgs { return winrmArgs{User: "u", Password: "p"} }
	a := base()
	if err := a.normalize(); err != nil || a.Protocol != "https" || a.Port != 5986 || a.Auth != "ntlm" {
		t.Fatalf("defaults: %v %+v", err, a)
	}
	a = base()
	a.Protocol = "http"
	if err := a.normalize(); err != nil || a.Port != 5985 {
		t.Fatalf("http: %v %d", err, a.Port)
	}
	for name, mod := range map[string]func(*winrmArgs){
		"basic over http":   func(a *winrmArgs) { a.Auth, a.Protocol = "basic", "http" },
		"bad auth":          func(a *winrmArgs) { a.Auth = "digest" },
		"bad protocol":      func(a *winrmArgs) { a.Protocol = "ftp" },
		"no password":       func(a *winrmArgs) { a.Password = "" },
		"become with cmd":   func(a *winrmArgs) { a.UseCmd, a.Become = true, &becomeWin{Enabled: true} },
		"bad run level":     func(a *winrmArgs) { a.Become = &becomeWin{Enabled: true, RunLevel: "root"} },
		"bad task name":     func(a *winrmArgs) { a.Become = &becomeWin{Enabled: true, TaskName: "a b';"} },
		"port out of range": func(a *winrmArgs) { a.Port = 70000 },
		"chunk too large":   func(a *winrmArgs) { a.Upload = &winrmUpload{Dest: "x", ChunkKB: 1000} },
	} {
		a := base()
		mod(&a)
		if err := a.normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWinRMCheck(t *testing.T) {
	for name, with := range map[string]map[string]any{
		"unknown":      {"hosts": "a", "command": "x", "insecure": true},
		"skip tls":     {"hosts": "a", "command": "x", "skip_verify": true},
		"no hosts":     {"command": "x"},
		"nothing":      {"hosts": "a"},
		"nested field": {"hosts": "a", "command": "x", "become": map[string]any{"pass": "x"}},
	} {
		if err := (winrmAction{}).Check(with); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (winrmAction{}).Check(map[string]any{"hosts": "{{ h }}", "command": "x"}); err != nil {
		t.Error(err)
	}
}

func TestCleanCLIXML(t *testing.T) {
	in := `#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">boom_x000D__x000A_</S><S S="Error">&lt;bad&gt;_x000D__x000A_</S></Objs>`
	if got := cleanCLIXML(in); got != "boom\n<bad>" {
		t.Fatalf("%q", got)
	}
	if got := cleanCLIXML("plain"); got != "plain" {
		t.Fatalf("%q", got)
	}
}

func TestPSScript(t *testing.T) {
	s := psScript("Write-Output 'ü'")
	if s[0] != 0xEF || s[1] != 0xBB || s[2] != 0xBF || !strings.Contains(string(s), "Write-Output 'ü'") || !strings.HasSuffix(string(s), "exit 0\r\n") {
		t.Fatalf("%q", s)
	}
}

// fakeHost plays a Windows host for the become flow.
type fakeHost struct {
	mu       sync.Mutex
	lines    []string
	stdins   []string
	polls    int
	cleaned  bool
	failExit int
	blockRun bool
}

func (h *fakeHost) do(ctx context.Context, line, stdin string) (string, string, int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lines = append(h.lines, line)
	h.stdins = append(h.stdins, stdin)
	script := decodeLine(line)
	switch {
	case strings.Contains(script, "Register-ScheduledTask"):
		return "", "", 0, nil
	case strings.Contains(script, "IMAS-STATE:done"):
		h.polls++
		if h.blockRun {
			return mkState + "running\n", "", 0, nil
		}
		if h.polls < 2 {
			return mkState + "running\n", "", 0, nil
		}
		return mkState + "done\n", "", 0, nil
	case strings.Contains(script, "Read-Cap"):
		b := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
		return mkOut + b("hello") + "\n" + mkErr + b("warn") + "\n" + mkExit + "7\n", "", 0, nil
	case strings.Contains(script, "Unregister-ScheduledTask"):
		h.cleaned = true
		return "", "", 0, nil
	}
	return "", "", 1, errors.New("unexpected script")
}

// decodeLine reverses winrm.Powershell for a test.
func decodeLine(line string) string {
	_, enc, _ := strings.Cut(line, "-EncodedCommand ")
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return line
	}
	var b strings.Builder
	for i := 0; i+1 < len(raw); i += 2 {
		b.WriteRune(rune(raw[i]) | rune(raw[i+1])<<8)
	}
	return b.String()
}

func TestRunBecomeKeepsPasswordOffTheCommandLine(t *testing.T) {
	h := &fakeHost{}
	r := &winrmRun{do: h.do}
	b := &becomeWin{Enabled: true, User: "svc", Password: "Sup3r-Pw!", RunLevel: "highest"}
	if err := b.normalize("x", "y"); err != nil {
		t.Fatal(err)
	}
	old := becomePollForTest(t)
	defer old()
	out, errOut, code, err := r.runBecome(context.Background(), b, "Write-Output 'Sup3r-Pw!-not-really'")
	if err != nil || out != "hello" || errOut != "warn" || code != 7 {
		t.Fatalf("out=%q err=%q code=%d error=%v", out, errOut, code, err)
	}
	if !h.cleaned {
		t.Fatal("no cleanup")
	}
	var register int
	for i, line := range h.lines {
		script := decodeLine(line)
		if strings.Contains(line, "Sup3r-Pw!") || strings.Contains(script, "Sup3r-Pw!") {
			t.Fatalf("the password is on a command line or in a script (call %d)", i)
		}
		if strings.Contains(script, "Register-ScheduledTask") {
			register++
			if !strings.HasPrefix(h.stdins[i], "Sup3r-Pw!\r\n") {
				t.Fatalf("the password does not come first on stdin: %q", h.stdins[i])
			}
		} else if h.stdins[i] != "" {
			t.Fatalf("stdin on an unrelated call %d", i)
		}
	}
	if register != 1 {
		t.Fatalf("registered %d times", register)
	}
}

func TestRunBecomeCleansUpOnCancel(t *testing.T) {
	h := &fakeHost{blockRun: true}
	r := &winrmRun{do: h.do}
	b := &becomeWin{Enabled: true, User: "svc", Password: "p", RunLevel: "limited"}
	old := becomePollForTest(t)
	defer old()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, _, _, err := r.runBecome(ctx, b, "Start-Sleep 99")
	if err == nil {
		t.Fatal("no error")
	}
	if !h.cleaned {
		t.Fatal("the task and directory were not removed after cancel")
	}
}

func TestRunBecomeTimeout(t *testing.T) {
	h := &fakeHost{blockRun: true}
	r := &winrmRun{do: h.do}
	b := &becomeWin{Enabled: true, User: "svc", Password: "p", Timeout: duration(100 * time.Millisecond)}
	old := becomePollForTest(t)
	defer old()
	_, _, _, err := r.runBecome(context.Background(), b, "x")
	if err == nil || !strings.Contains(err.Error(), "did not end") || !h.cleaned {
		t.Fatalf("err=%v cleaned=%v", err, h.cleaned)
	}
}

func TestMarker(t *testing.T) {
	if marker("a\r\nIMAS-EXIT:5\r\n", mkExit) != "5" || marker("x", mkExit) != "" {
		t.Fatal("marker")
	}
}

func TestLongScriptGoesThroughAFile(t *testing.T) {
	h := &fakeFiles{}
	r := &winrmRun{do: h.do}
	script := strings.Repeat("Write-Output 'x'\n", 400) // 6.8 kB
	if _, _, _, err := r.runPS(context.Background(), script); err != nil {
		t.Fatal(err)
	}
	if len(h.lines) < 3 {
		t.Fatalf("want upload, run and remove, got %d calls", len(h.lines))
	}
	for _, l := range h.lines {
		if len(l) > 8000 {
			t.Fatalf("a command line of %d characters", len(l))
		}
	}
	last := decodeLine(h.lines[len(h.lines)-1])
	if !strings.Contains(last, "Remove-Item") {
		t.Fatalf("the file is not removed: %s", last)
	}
	// A short one does not.
	h2 := &fakeFiles{}
	if _, _, _, err := (&winrmRun{do: h2.do}).runPS(context.Background(), "Get-Date"); err != nil || len(h2.lines) != 1 {
		t.Fatalf("%v %d", err, len(h2.lines))
	}
}

type fakeFiles struct{ lines []string }

func (f *fakeFiles) do(_ context.Context, line, _ string) (string, string, int, error) {
	f.lines = append(f.lines, line)
	return "", "", 0, nil
}

// becomePollForTest makes the poll interval short and returns a restore.
func becomePollForTest(t *testing.T) func() {
	t.Helper()
	old := becomePoll
	becomePoll = 10 * time.Millisecond
	return func() { becomePoll = old }
}
