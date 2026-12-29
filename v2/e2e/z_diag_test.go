package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestZDiag(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("diagnostic")
	}
	e := New(t)
	const mark = `$s=[Diagnostics.Process]::GetCurrentProcess().StartTime; function m($n){[Console]::Out.WriteLine("$n " + [int]([DateTime]::Now-$s).TotalMilliseconds)}; `
	body := func(sp string) string {
		return mark + `m start; Write-Output partial; m output; $p = Start-Process -FilePath ping -ArgumentList '-n','2','127.0.0.1' -PassThru ` + sp +
			`; m started; Set-Content -Path '` + e.Path("pid") + `' -Value $p.Id; m content; Wait-Process -Id $p.Id; m waited; $env:PSModulePath`
	}
	persist := os.Getenv("LOCALAPPDATA")
	variants := []struct {
		name, sp string
		env      map[string]string
	}{
		{"asis", "-WindowStyle Hidden", nil},
		{"nonewwindow", "-NoNewWindow", nil},
		{"realprofile", "-WindowStyle Hidden", map[string]string{"LOCALAPPDATA": persist, "APPDATA": os.Getenv("APPDATA"), "USERPROFILE": os.Getenv("USERPROFILE")}},
	}
	for round := 0; round < 4; round++ {
		for _, v := range variants {
			env, _ := json.Marshal(v.env)
			if v.env == nil {
				env = []byte("{}")
			}
			spec := e.Write(fmt.Sprintf("d-%s-%d.yaml", v.name, round),
				"type: action\ntimeout_seconds: 120\npayload:\n  action: shell\n  with:\n    command: "+quoteYAML(body(v.sp))+"\n    env: "+string(env)+"\n")
			rec, _ := e.Job("-spec", spec)
			began := time.Now()
			res, _ := e.Deliver(rec)
			t.Log(v.name, strconv.Itoa(round), "total", time.Since(began).Round(time.Millisecond), res.Status, "\n"+res.Body.Stdout, res.Body.Stderr)
		}
	}
}
