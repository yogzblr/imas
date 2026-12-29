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
	root := os.Getenv("SystemRoot")
	fast := func(extra []string) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, root+`\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-NonInteractive", "-Command", script)
		cmd.Env, cmd.Dir = append(agent.ChildEnv(t.TempDir(), nil), extra...), t.TempDir()
		began := time.Now()
		out, err := cmd.CombinedOutput()
		ok := err == nil && ctx.Err() == nil
		var names []string
		for _, kv := range extra {
			k, _, _ := strings.Cut(kv, "=")
			names = append(names, k)
		}
		t.Log("probe", ok, time.Since(began).Round(time.Millisecond), len(extra), strings.Join(names, ","), strings.Join(strings.Fields(string(out)), " "))
		return ok
	}
	have := map[string]bool{}
	for _, kv := range agent.ChildEnv("x", nil) {
		k, _, _ := strings.Cut(kv, "=")
		have[strings.ToUpper(k)] = true
	}
	var rest []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if k != "" && !have[strings.ToUpper(k)] {
			rest = append(rest, kv)
		}
	}
	if fast(nil) || !fast(rest) {
		t.Fatal("cannot bisect")
	}
	// ddmin: the smallest set of extra variables that keeps PowerShell fast.
	for n := 2; len(rest) > 1; {
		size := (len(rest) + n - 1) / n
		reduced := false
		for i := 0; i < len(rest) && !reduced; i += size {
			chunk := rest[i:min(i+size, len(rest))]
			other := append(append([]string{}, rest[:i]...), rest[min(i+size, len(rest)):]...)
			if fast(chunk) {
				rest, n, reduced = chunk, 2, true
			} else if n > 2 && fast(other) {
				rest, n, reduced = other, n-1, true
			}
		}
		if !reduced {
			if n >= len(rest) {
				break
			}
			n = min(2*n, len(rest))
		}
	}
	t.Log("NEEDED:", strings.Join(rest, " ; "))
}
