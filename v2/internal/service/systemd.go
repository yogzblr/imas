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
func unit(spec Spec) string {
	var b strings.Builder
	b.WriteString("[Unit]\nDescription=" + oneLine(spec.Description) + "\nAfter=network-online.target\nWants=network-online.target\n\n")
	b.WriteString("[Service]\nType=simple\nExecStart=" + quote(spec.Executable))
	for _, a := range spec.Args {
		b.WriteString(" " + quote(a))
	}
	b.WriteString("\nRestart=on-failure\nRestartSec=5\nKillMode=control-group\nDelegate=yes\nTimeoutStopSec=60\n\n[Install]\nWantedBy=multi-user.target\n")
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
	if err := os.WriteFile(s.path(spec.Name), []byte(unit(spec)), 0o644); err != nil {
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
	if err := os.Remove(s.path(name)); err != nil {
		return err
	}
	return s.ctl(ctx, "daemon-reload")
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
