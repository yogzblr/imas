package appdeploy

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/tmpl"
)

var quoteCases = []string{
	"$(echo INJECTED)", "`echo INJECTED`", "${HOME}", "$env:PATH", `a "b" c`, `back\slash`,
	"x'; echo INJECTED; '", "x\u2019; echo INJECTED; \u2018", "it's $(echo INJECTED)",
	"two\nlines $(x)", "plain",
}

// A quoted value reaches the program as it is.
func TestQuoteFiltersForTheShell(t *testing.T) {
	r, err := tmpl.NewRenderer(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	shell := func(cmd string) *exec.Cmd { return exec.Command("/bin/sh", "-c", cmd) }
	command := "printf %s {{ p | FILTER }}"
	filters := []string{"quote", "squote"}
	if runtime.GOOS == "windows" {
		if r, err = r.PowerShell(); err != nil {
			t.Fatal(err)
		}
		shell = func(cmd string) *exec.Cmd {
			return exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "+cmd)
		}
		command = "[Console]::Out.Write({{ p | FILTER }})"
		filters = []string{"quote", "squote", "psquote"}
	}
	for _, f := range filters {
		for _, value := range quoteCases {
			cmd, err := r.Render(strings.Replace(command, "FILTER", f, 1), map[string]any{"p": value})
			if err != nil {
				t.Fatal(err)
			}
			out, err := shell(cmd).CombinedOutput()
			if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != value {
				t.Errorf("%s of %q: command %s gave %q %v", f, value, cmd, out, err)
			}
		}
	}
}

// In a PowerShell step quote and squote quote for PowerShell.
func TestPowerShellQuoting(t *testing.T) {
	r, err := tmpl.NewRenderer(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := r.PowerShell()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"quote", "squote", "psquote"} {
		got, err := ps.Render("{{ p | "+f+" }}", map[string]any{"p": "x'; calc \u2019 $(y)"})
		if want := "'x''; calc \u2019\u2019 $(y)'"; err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", f, got, err, want)
		}
	}
	// The renderer it came from is unchanged.
	if got, _ := r.Render("{{ p | squote }}", map[string]any{"p": "a'b"}); got != `'a'\''b'` {
		t.Errorf("POSIX squote = %q", got)
	}
	for _, c := range []struct {
		uses, goos string
		want       bool
	}{{"windows_shell", "windows", true}, {"shell", "windows", true}, {"shell", "linux", false}, {"template", "windows", false}} {
		if powerShellStep(c.uses, c.goos) != c.want {
			t.Errorf("%s on %s", c.uses, c.goos)
		}
	}
}
