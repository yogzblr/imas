package e2e

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/agent"
)

func TestZDiag(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("diagnostic")
	}
	const script = `$s=[Diagnostics.Process]::GetCurrentProcess().StartTime; function m($n){[Console]::Out.WriteLine("$n " + [int]([DateTime]::Now-$s).TotalMilliseconds)}; m start; Write-Output partial; m utility; Set-Content -Path x.txt -Value 1; m management; Start-Process -FilePath ping -ArgumentList '-n','1','127.0.0.1' -WindowStyle Hidden; m startprocess`
	sys := os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\Modules`
	full := os.Environ()
	min := func() []string { return agent.ChildEnv(t.TempDir(), nil) }
	with := func(env []string, keys ...string) []string {
		for _, k := range keys {
			env = append(env, k+"="+os.Getenv(k))
		}
		return env
	}
	variants := []struct {
		name string
		env  func() []string
	}{
		{"full", func() []string { return full }},
		{"min", min},
		{"min+sysmodules", func() []string { return append(min(), "PSModulePath="+sys) }},
		{"min+PSModulePath", func() []string { return with(min(), "PSModulePath") }},
		{"min+profile", func() []string { return with(min(), "USERPROFILE", "APPDATA", "LOCALAPPDATA") }},
		{"min+localappdata", func() []string { return with(min(), "LOCALAPPDATA") }},
		{"min+common", func() []string {
			return with(min(), "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432", "PUBLIC", "COMPUTERNAME", "USERNAME", "USERDOMAIN", "HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "DriverData", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL", "PROCESSOR_REVISION")
		}},
		{"full-PSModulePath", func() []string {
			var out []string
			for _, kv := range full {
				if !strings.HasPrefix(strings.ToUpper(kv), "PSMODULEPATH=") {
					out = append(out, kv)
				}
			}
			return out
		}},
	}
	root := os.Getenv("SystemRoot")
	for round := 0; round < 3; round++ {
		for _, v := range variants {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			cmd := exec.CommandContext(ctx, root+`\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", script)
			cmd.Env, cmd.Dir = v.env(), t.TempDir()
			began := time.Now()
			out, err := cmd.CombinedOutput()
			cancel()
			t.Log(v.name, round, "total", time.Since(began).Round(time.Millisecond), err, strings.Join(strings.Fields(string(out)), " "))
			time.Sleep(time.Second)
		}
	}
}
