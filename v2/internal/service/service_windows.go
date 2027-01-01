package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// New returns the controller for this platform: the Windows service manager.
func New() Controller { return winCtl{} }

type winCtl struct{}

func connect() (*mgr.Mgr, error) { return mgr.Connect() }

func open(m *mgr.Mgr, name string) (*mgr.Service, error) {
	if !validName.MatchString(name) {
		return nil, errors.New("service: bad service name")
	}
	return m.OpenService(name)
}

func (winCtl) Install(_ context.Context, spec Spec) error {
	if err := spec.check(); err != nil {
		return err
	}
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	// Arguments are quoted by the library; no shell is involved.
	s, err := m.CreateService(spec.Name, spec.Executable, mgr.Config{
		DisplayName: spec.Name, Description: spec.Description, StartType: mgr.StartAutomatic,
	}, spec.Args...)
	if err != nil {
		return err
	}
	defer s.Close()
	// Restart after a failure, and also when the agent ends itself with an
	// error code, as the soft watchdog does.
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 3600); err != nil {
		return err
	}
	return s.SetRecoveryActionsOnNonCrashFailures(true)
}

func (w winCtl) Uninstall(ctx context.Context, name string) error {
	if st, err := w.Status(ctx, name); err != nil {
		return err
	} else if st == Running {
		if err := w.Stop(ctx, name); err != nil {
			return err
		}
	}
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := open(m, name)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Delete()
}

func (winCtl) Start(_ context.Context, name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := open(m, name)
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Start()
}

// Stop returns once the service has stopped; the service's processes are in a
// job of their own (the agent) and end with it.
func (winCtl) Stop(ctx context.Context, name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := open(m, name)
	if err != nil {
		return err
	}
	defer s.Close()
	st, err := s.Control(svc.Stop)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		return err
	}
	for st.State != svc.Stopped {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

func (winCtl) Status(_ context.Context, name string) (Status, error) {
	m, err := connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := open(m, name)
	if err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return NotInstalled, nil
		}
		return "", err
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return "", fmt.Errorf("service: %w", err)
	}
	if st.State == svc.Stopped {
		return Stopped, nil
	}
	return Running, nil
}
