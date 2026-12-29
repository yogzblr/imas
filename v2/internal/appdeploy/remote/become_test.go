package remote

import (
	"strings"
	"testing"
)

// unquote is a minimal POSIX parser for what shellQuote produces.
func unquote(t *testing.T, s string) string {
	t.Helper()
	var out strings.Builder
	for i := 0; i < len(s); {
		switch s[i] {
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				t.Fatalf("unterminated quote in %s", s)
			}
			out.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case '\\':
			out.WriteByte(s[i+1])
			i += 2
		default:
			t.Fatalf("unquoted character %q in %s", s[i], s)
		}
	}
	return out.String()
}

func TestShellQuoteRoundTrip(t *testing.T) {
	for _, in := range []string{"", "plain", "it's", "a b", "$(id)", "`id`", "a;b|c&d", "'", "''", "\\", "line\nbreak", `"dq"`, "-n"} {
		if got := unquote(t, shellQuote(in)); got != in {
			t.Errorf("%q -> %s -> %q", in, shellQuote(in), got)
		}
	}
}

func TestBecomeWrap(t *testing.T) {
	cases := []struct {
		name      string
		b         *becomeSSH
		conn      string
		line      string
		stdin     string
		wantError bool
	}{
		{"off", nil, "u", "echo hi", "", false},
		{"disabled", &becomeSSH{Method: "sudo"}, "u", "echo hi", "", false},
		{"sudo default", &becomeSSH{Enabled: true}, "u", `sudo '-n' -u 'root' -- sh -c 'echo hi'`, "", false},
		{"same user", &becomeSSH{Enabled: true, User: "u"}, "u", "echo hi", "", false},
		{"root connecting", &becomeSSH{Enabled: true}, "root", "echo hi", "", false},
		{"sudo user flags", &becomeSSH{Enabled: true, User: "app", Flags: "-n -H"}, "u", `sudo '-n' '-H' -u 'app' -- sh -c 'echo hi'`, "", false},
		{"sudo password drops -n", &becomeSSH{Enabled: true, Password: "p w", Flags: "-n -H"}, "u", `sudo -S -p '' '-H' -u 'root' -- sh -c 'echo hi'`, "p w\n", false},
		{"su", &becomeSSH{Enabled: true, Method: "su", User: "app"}, "u", `su -l 'app' -c 'echo hi'`, "", false},
		{"doas", &becomeSSH{Enabled: true, Method: "doas"}, "u", `doas -u 'root' sh -c 'echo hi'`, "", false},
		{"pbrun", &becomeSSH{Enabled: true, Method: "pbrun"}, "u", `pbrun -u 'root' sh -c 'echo hi'`, "", false},
		{"unknown method", &becomeSSH{Enabled: true, Method: "runas"}, "u", "", "", true},
		{"password for su", &becomeSSH{Enabled: true, Method: "su", Password: "x"}, "u", "", "", true},
		{"option as user", &becomeSSH{Enabled: true, User: "-u"}, "u", "", "", true},
		{"user with space", &becomeSSH{Enabled: true, User: "a b"}, "u", "", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line, stdin, err := c.b.wrap(c.conn, "echo hi")
			if (err != nil) != c.wantError {
				t.Fatalf("err = %v", err)
			}
			if line != c.line || stdin != c.stdin {
				t.Fatalf("line %q stdin %q\nwant %q %q", line, stdin, c.line, c.stdin)
			}
			if c.b != nil && c.b.Password != "" && strings.Contains(line, c.b.Password) {
				t.Fatal("the password is on the command line")
			}
		})
	}
}

func TestBecomeCommandIsOneWord(t *testing.T) {
	cmd := "echo 'a'; rm -rf $HOME #\"\n`x`"
	line, _, err := (&becomeSSH{Enabled: true}).wrap("u", cmd)
	if err != nil {
		t.Fatal(err)
	}
	_, quoted, _ := strings.Cut(line, "sh -c ")
	if unquote(t, quoted) != cmd {
		t.Fatalf("the command did not survive quoting: %s", quoted)
	}
}
