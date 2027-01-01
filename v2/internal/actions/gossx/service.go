package gossx

// A service that does not exist must fail its check, whatever the check says.
// goss answers `running: false` and `enabled: false` for a misspelt unit, so
// `service: {typo: {running: false}}` passes. On Unix the agent wraps goss's
// service so that running and enabled are errors for a service that is not
// there.

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/goss-org/goss/system"
	"github.com/goss-org/goss/util"
)

// strictService fails Running and Enabled for a service that does not exist.
type strictService struct {
	inner  system.Service
	exists func() (bool, error)
}

func (s *strictService) must() error {
	ok, err := s.exists()
	if err != nil {
		return fmt.Errorf("cannot tell whether service %q exists: %w", s.inner.Service(), err)
	}
	if !ok {
		return fmt.Errorf("no such service %q", s.inner.Service())
	}
	return nil
}

func (s *strictService) Service() string              { return s.inner.Service() }
func (s *strictService) Exists() (bool, error)        { return s.inner.Exists() }
func (s *strictService) RunLevels() ([]string, error) { return s.inner.RunLevels() }

func (s *strictService) Running() (bool, error) {
	if err := s.must(); err != nil {
		return false, err
	}
	return s.inner.Running()
}

func (s *strictService) Enabled() (bool, error) {
	if err := s.must(); err != nil {
		return false, err
	}
	return s.inner.Enabled()
}

// strictServices makes sys's services strict. With systemd, a service exists
// when its unit is loaded (`systemctl show -p LoadState`, which systemd 219
// has too): a unit file, an alias, a transient unit, or a masked one. Without
// systemd (upstart, SysV init, Alpine) goss's own Exists is used: an init
// script or job of that name.
func strictServices(sys *system.System) {
	base := sys.NewService
	sys.NewService = func(ctx context.Context, name string, s *system.System, c util.Config) system.Service {
		svc := base(ctx, name, s, c)
		st := &strictService{inner: svc, exists: svc.Exists}
		if _, ok := svc.(*system.ServiceSystemd); ok {
			st.exists = func() (bool, error) { return systemdLoaded(ctx, name) }
		}
		return st
	}
}

// systemdLoaded asks systemd whether it has a unit of that name loaded.
func systemdLoaded(ctx context.Context, name string) (bool, error) {
	if name == "" || strings.ContainsAny(name, "/\x00 \t\n") || strings.HasPrefix(name, "-") {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	unit := name
	if !strings.Contains(unit, ".") {
		unit += ".service"
	}
	cmd := exec.CommandContext(ctx, "systemctl", "show", "-p", "LoadState", "--", unit)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("systemctl: %w", err)
	}
	state := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out.String()), "LoadState="))
	switch state {
	case "not-found", "":
		return false, nil
	case "error":
		return false, fmt.Errorf("the unit cannot be loaded")
	}
	return true, nil
}
