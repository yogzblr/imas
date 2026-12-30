package appdeploy

import (
	"runtime"
	"strings"
	"testing"
)

// A secret that a shell step writes across one of the places its output is cut
// does not reach the result or the log, whole or in part.
func TestSecretAcrossAnOutputCutIsMasked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell")
	}
	const value = "SUPERSECRET-0123456789"
	for name, command := range map[string]string{
		// The last line of stderr is cut at 300 bytes: the review's case.
		"last line": `printf '%290s%s\n' '' "$T" | tr ' ' x >&2; exit 1`,
		// Stderr is kept to 4096 bytes.
		"stderr cap": `printf '%4085s\n%s' '' "$T" >&2; exit 1`,
		// Stdout is kept to half a MiB.
		"stdout cap": `head -c 524278 /dev/zero | tr '\0' x; printf '%s' "$T"`,
	} {
		t.Run(name, func(t *testing.T) {
			wf := "name: s\njobs:\n  - {name: A, steps: [{name: s, uses: shell, output: o, with: {command: '" +
				strings.ReplaceAll(command, "'", "''") + "', env: {T: \"{{ params.tok }}\"}}}]}\n"
			r := runWith(t, bundle(t, wf, "params:\n  tok: {type: string}\n"), Options{
				Allowed: []string{"shell"}, Secrets: map[string]string{"tok": value}, Environ: []string{"PATH=/usr/bin:/bin"},
			})
			text := r.log
			if r.err != nil {
				text += r.err.Error()
			}
			for _, s := range r.rep.Steps {
				text += s.Error
			}
			for _, v := range r.rep.Outputs {
				text += v.(string)
			}
			if i := strings.Index(text, "SUPE"); i >= 0 {
				t.Errorf("part of the secret is shown: %q", text[i:min(i+40, len(text))])
			}
			if !strings.Contains(text, "***") {
				t.Errorf("nothing was masked; the case does not reach the secret: %.200s", text)
			}
		})
	}
}
