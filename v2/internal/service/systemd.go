//go:build linux

package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// New returns the controller for this platform: systemd.
func New() Controller { return newSystemd("/etc/systemd/system", runSystemctl) }

// runner runs "systemctl" with arguments and returns its output.
type runner func(ctx context.Context, args ...string) ([]byte, error)

func runSystemctl(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "systemctl", args...)
	// No environment of ours goes to systemctl.
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}

type systemd struct {
	unitDir string
	run     runner
}

func newSystemd(unitDir string, run runner) *systemd { return &systemd{unitDir: unitDir, run: run} }

func (s *systemd) path(name string) string { return filepath.Join(s.unitDir, name+".service") }

// unit is the unit file for spec. Arguments are quoted for systemd's own
// parser, not a shell.
func unit(spec Spec) string { return unitFor(spec, host{}) }

// host is what decides which directives a systemd takes.
type host struct {
	version int  // systemd's version, 0 if not known
	unified bool // cgroup v2 only ("unified hierarchy")
}

// memoryDirective is MemoryMax on the unified hierarchy of systemd 231 and
// later. Elsewhere, including RHEL 7 (systemd 219) and RHEL 8 (239 on cgroup
// v1), it is the older MemoryLimit, which is the one that works there.
func (h host) memoryDirective() string {
	if h.unified && h.version >= 231 {
		return "MemoryMax"
	}
	return "MemoryLimit"
}

// mountUnitName is the name systemd gives the mount unit of path, as
// "systemd-escape --path --suffix=mount" would.
func mountUnitName(path string) string {
	p := strings.Trim(path, "/")
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '/':
			b.WriteByte('-')
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ':', c == '_', c == '.' && i > 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String() + ".mount"
}

func mountUnit(t Tmpfs) string {
	return "[Unit]\nDescription=Job directories of the IMAS agent (memory only)\n\n[Mount]\nWhat=tmpfs\nWhere=" + t.Path +
		"\nType=tmpfs\nOptions=size=" + strconv.FormatInt(t.SizeBytes, 10) + ",mode=0711,nosuid,nodev\n"
}

func unitFor(spec Spec, h host) string {
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=" + oneLine(spec.Description) + "\nAfter=network-online.target\nWants=network-online.target\n")
	if spec.JobsTmpfs != nil {
		b.WriteString("RequiresMountsFor=" + spec.JobsTmpfs.Path + "\n# imas-mount: " + mountUnitName(spec.JobsTmpfs.Path) + "\n")
	}
	b.WriteString("\n")
	b.WriteString("[Service]\nType=simple\nExecStart=" + quote(spec.Executable))
	for _, a := range spec.Args {
		b.WriteString(" " + quote(a))
	}
	b.WriteString("\nRestart=on-failure\nRestartSec=5\nKillMode=control-group\nDelegate=yes\nTimeoutStopSec=60\n")
	if len(spec.StopPost) > 0 {
		b.WriteString("ExecStopPost=")
		for i, a := range spec.StopPost {
			if i > 0 {
				b.WriteString(" ")
			}
			b.WriteString(quote(a))
		}
		b.WriteString("\n")
	}
	if l := spec.Limits; l != nil {
		if l.MemoryBytes > 0 {
			b.WriteString("MemoryAccounting=yes\n" + h.memoryDirective() + "=" + strconv.FormatInt(l.MemoryBytes, 10) + "\n")
		}
		if l.Tasks > 0 {
			b.WriteString("TasksAccounting=yes\nTasksMax=" + strconv.Itoa(l.Tasks) + "\n")
		}
		if l.CPUPercent > 0 {
			b.WriteString("CPUAccounting=yes\nCPUQuota=" + strconv.Itoa(l.CPUPercent) + "%\n")
		}
	}
	b.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return b.String()
}

func oneLine(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ", "%", "%%").Replace(s)
}

// quote makes one systemd word: double quotes, with backslash, quote, dollar
// and percent escaped.
func quote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", "$$", "%", "%%", "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

func (s *systemd) ctl(ctx context.Context, args ...string) error {
	if out, err := s.run(ctx, args...); err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *systemd) Install(ctx context.Context, spec Spec) error {
	if err := spec.check(); err != nil {
		return err
	}
	if _, err := os.Stat(s.path(spec.Name)); err == nil {
		return errors.New("service: already installed")
	}
	h := host{}
	if spec.Limits != nil {
		h = s.detect(ctx)
	}
	if t := spec.JobsTmpfs; t != nil {
		if err := os.WriteFile(filepath.Join(s.unitDir, mountUnitName(t.Path)), []byte(mountUnit(*t)), 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(s.path(spec.Name), []byte(unitFor(spec, h)), 0o644); err != nil {
		return err
	}
	if err := s.ctl(ctx, "daemon-reload"); err != nil {
		return err
	}
	return s.ctl(ctx, "enable", spec.Name+".service")
}

func (s *systemd) Uninstall(ctx context.Context, name string) error {
	if !validName.MatchString(name) {
		return errors.New("service: bad service name")
	}
	if st, err := s.Status(ctx, name); err != nil {
		return err
	} else if st == Running {
		if err := s.Stop(ctx, name); err != nil {
			return err
		}
	}
	_ = s.ctl(ctx, "disable", name+".service")
	mount := s.mountOf(name)
	if err := os.Remove(s.path(name)); err != nil {
		return err
	}
	if mount != "" {
		_ = s.ctl(ctx, "stop", mount)
		_ = os.Remove(filepath.Join(s.unitDir, mount))
	}
	return s.ctl(ctx, "daemon-reload")
}

// mountOf is the mount unit the service's unit file names, or "".
func (s *systemd) mountOf(name string) string {
	b, err := os.ReadFile(s.path(name))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if m, ok := strings.CutPrefix(line, "# imas-mount: "); ok && strings.HasSuffix(m, ".mount") && !strings.ContainsAny(m, "/ ") {
			return m
		}
	}
	return ""
}

// detect asks systemd for its version and looks at the cgroup layout.
func (s *systemd) detect(ctx context.Context) host {
	var h host
	if out, err := s.run(ctx, "--version"); err == nil {
		// "systemd 219" or "systemd 249 (249.11-0ubuntu3)".
		if f := strings.Fields(string(out)); len(f) >= 2 && f[0] == "systemd" {
			h.version, _ = strconv.Atoi(f[1])
		}
	}
	_, err := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	h.unified = err == nil
	return h
}

func (s *systemd) Start(ctx context.Context, name string) error {
	if !validName.MatchString(name) {
		return errors.New("service: bad service name")
	}
	return s.ctl(ctx, "start", name+".service")
}

// Stop returns once systemd has stopped the unit and, with
// KillMode=control-group, every process in it.
func (s *systemd) Stop(ctx context.Context, name string) error {
	if !validName.MatchString(name) {
		return errors.New("service: bad service name")
	}
	return s.ctl(ctx, "stop", name+".service")
}

func (s *systemd) Status(ctx context.Context, name string) (Status, error) {
	if !validName.MatchString(name) {
		return "", errors.New("service: bad service name")
	}
	if _, err := os.Stat(s.path(name)); errors.Is(err, os.ErrNotExist) {
		return NotInstalled, nil
	}
	// "is-active" exits non-zero for every state but active.
	out, _ := s.run(ctx, "is-active", name+".service")
	switch strings.TrimSpace(string(out)) {
	case "active", "activating", "reloading":
		return Running, nil
	}
	return Stopped, nil
}
