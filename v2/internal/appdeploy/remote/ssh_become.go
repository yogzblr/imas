package remote

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// becomeSSH is the "become" block of the ssh action.
type becomeSSH struct {
	Enabled  bool   `json:"enabled"`
	Method   string `json:"method"`
	User     string `json:"user"`
	Flags    string `json:"flags"`
	Password string `json:"password"`
}

var userName = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9_.@\\-]{0,127}$`)

// validate checks the block. Rendered or not, an unknown method is an error:
// a run without escalation must never follow from a typo.
func (b *becomeSSH) validate() error {
	if b == nil || !b.Enabled {
		return nil
	}
	switch b.method() {
	case "sudo", "su", "doas", "pbrun":
	default:
		return fmt.Errorf("become: unknown method %q", b.Method)
	}
	if !userName.MatchString(b.user()) {
		return errors.New("become: the user name is not valid")
	}
	if b.Password != "" && b.method() != "sudo" {
		return fmt.Errorf("become: a password is supported for sudo only, not %s", b.method())
	}
	return nil
}

func (b *becomeSSH) method() string {
	if b.Method == "" {
		return "sudo"
	}
	return b.Method
}

func (b *becomeSSH) user() string {
	if b.User == "" {
		return "root"
	}
	return b.User
}

// wrap returns the command line that runs cmd as the target user, and the text
// for the session's stdin (the sudo password, never part of the command line).
// It changes nothing when become is off or the connecting user is the target.
func (b *becomeSSH) wrap(connUser, cmd string) (line, stdin string, err error) {
	if b == nil || !b.Enabled {
		return cmd, "", nil
	}
	if err := b.validate(); err != nil {
		return "", "", err
	}
	if b.user() == connUser {
		return cmd, "", nil
	}
	flags := strings.Fields(b.Flags)
	if b.Flags == "" && b.method() == "sudo" {
		flags = []string{"-n"}
	}
	args := []string{b.method()}
	switch b.method() {
	case "sudo":
		if b.Password != "" {
			// -n would refuse to read the password.
			flags = dropFlag(flags, "-n")
			args = append(args, "-S", "-p", "''")
			stdin = b.Password + "\n"
		}
		for _, f := range flags {
			args = append(args, shellQuote(f))
		}
		args = append(args, "-u", shellQuote(b.user()), "--")
	case "su":
		for _, f := range flags {
			args = append(args, shellQuote(f))
		}
		// su reads no password here: it works from root or with a rule that
		// needs none. "-c" takes the command as one word.
		args = append(args, "-l", shellQuote(b.user()), "-c", shellQuote(cmd))
		return strings.Join(args, " "), "", nil
	case "doas":
		for _, f := range flags {
			args = append(args, shellQuote(f))
		}
		args = append(args, "-u", shellQuote(b.user()))
	case "pbrun":
		for _, f := range flags {
			args = append(args, shellQuote(f))
		}
		args = append(args, "-u", shellQuote(b.user()))
	}
	args = append(args, "sh", "-c", shellQuote(cmd))
	return strings.Join(args, " "), stdin, nil
}

func dropFlag(flags []string, drop string) []string {
	out := flags[:0:0]
	for _, f := range flags {
		if f != drop {
			out = append(out, f)
		}
	}
	return out
}
