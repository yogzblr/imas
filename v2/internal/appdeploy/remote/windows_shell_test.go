package remote

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWindowsShellRefusedElsewhere(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("this checks the refusal on other systems")
	}
	if err := (windowsShell{}).Check(map[string]any{"command": "x"}); err == nil {
		t.Fatal("Check accepted windows_shell on " + runtime.GOOS)
	}
	if _, err := (windowsShell{}).Run(context.Background(), testEnv(t), map[string]any{"command": "x"}); err == nil {
		t.Fatal("Run accepted windows_shell on " + runtime.GOOS)
	}
}

func TestWindowsShellCheckKeys(t *testing.T) {
	if err := (windowsShell{}).Check(map[string]any{"command": "x", "shell": "cmd"}); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func winEnv(t *testing.T) (envDir string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("runs the local PowerShell, on Windows only")
	}
	return t.TempDir()
}

func TestWindowsShellRuns(t *testing.T) {
	winEnv(t)
	env := testEnv(t)
	env.Environ = os.Environ()
	run := func(with map[string]any) (string, error) {
		o, err := windowsShell{}.Run(context.Background(), env, with)
		return o.Stdout, err
	}
	if out, err := run(map[string]any{"command": "Write-Output 'héllo'; Write-Output $env:IMAS_X", "env": map[string]any{"IMAS_X": "v1"}}); err != nil || strings.TrimSpace(out) != "héllo\r\nv1" && strings.TrimSpace(out) != "héllo\nv1" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	// The default directory is the bundle's; "dir" is relative to it.
	if err := os.Mkdir(filepath.Join(env.ManifestDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := run(map[string]any{"command": "(Get-Location).Path", "dir": "sub"}); err != nil || !strings.HasSuffix(strings.TrimSpace(out), `\sub`) {
		t.Fatalf("dir: out=%q err=%v", out, err)
	}
	// The real exit code: a native command's, and 1 for a cmdlet error.
	if _, err := run(map[string]any{"command": "cmd.exe /c exit 7"}); err == nil || !strings.Contains(err.Error(), "status 7") {
		t.Fatalf("native exit: %v", err)
	}
	if _, err := run(map[string]any{"command": "Get-Item C:\\does-not-exist-imas"}); err == nil || !strings.Contains(err.Error(), "status 1") {
		t.Fatalf("cmdlet error: %v", err)
	}
	if _, err := run(map[string]any{"command": "exit 4"}); err == nil || !strings.Contains(err.Error(), "status 4") {
		t.Fatalf("exit 4: %v", err)
	}
	// The script file is removed.
	left, _ := filepath.Glob(filepath.Join(env.WorkDir, "ws-*.ps1"))
	if len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

func TestWindowsShellCancel(t *testing.T) {
	winEnv(t)
	env := testEnv(t)
	env.Environ = os.Environ()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	t0 := time.Now()
	_, err := windowsShell{}.Run(ctx, env, map[string]any{"command": "Start-Sleep -Seconds 60"})
	if err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("err=%v", err)
	}
	if time.Since(t0) > 15*time.Second {
		t.Fatal("cancel was slow")
	}
}
