package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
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
	root := os.Getenv("SystemRoot")
	run := func(label, cache, tail string) {
		cmd := exec.Command(root+`\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", script+tail)
		cmd.Env, cmd.Dir = agent.ChildEnv(t.TempDir(), nil), t.TempDir()
		if cache != "" {
			cmd.Env = append(cmd.Env, "PSModuleAnalysisCachePath="+cache)
		}
		began := time.Now()
		out, err := cmd.CombinedOutput()
		size := int64(-1)
		if fi, e := os.Stat(cache); e == nil {
			size = fi.Size()
		}
		t.Log(label, time.Since(began).Round(time.Millisecond), err, "cache bytes", size, strings.Join(strings.Fields(string(out)), " "))
	}
	a := filepath.Join(t.TempDir(), "sub", "ModuleAnalysisCache")
	for i := 0; i < 4; i++ {
		run("short", a, "")
	}
	b := filepath.Join(t.TempDir(), "ModuleAnalysisCache")
	run("linger", b, "; Start-Sleep 20")
	for i := 0; i < 3; i++ {
		run("after-linger", b, "")
	}
	real := filepath.Join(os.Getenv("LOCALAPPDATA"), `Microsoft\Windows\PowerShell\ModuleAnalysisCache`)
	for i := 0; i < 3; i++ {
		run("real-localappdata", real, "")
	}
	t.Log("system PSModuleAnalysisCachePath =", os.Getenv("PSModuleAnalysisCachePath"))
}
