package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/yogzblr/imas/v2/internal/agent"
	"github.com/yogzblr/imas/v2/internal/agentstats"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/proxy"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/internal/service"
)

// serveCmd runs "agent serve": the inbox and outbox loop, the sync loop and
// the health file. Under the Windows service manager it answers the manager.
func serveCmd(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	config := fs.String("config", "agent.json", "agent identity and keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := agent.LoadConfig(*config)
	if err != nil {
		return err
	}
	mask := &secret.Masker{}
	if px, err := proxy.Load(c.Proxy); err == nil {
		mask.Add(px.Secrets()...)
	}
	log := joblog.New(os.Stderr, "", 0, mask)
	serve := func(ctx context.Context) error { return agent.Serve(ctx, c, agent.SelfExecutor, log) }
	if ok, err := runAsWindowsService(c.ServiceName, serve); ok {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx)
}

// exitNoteCmd is "agent exit-note", run by systemd after the service ended
// (ExecStopPost). It records a stop that the memory or task limit caused, for
// the next start to report as last_exit "limit". It never fails.
func exitNoteCmd(args []string) error {
	fs := flag.NewFlagSet("exit-note", flag.ContinueOnError)
	config := fs.String("config", "agent.json", "agent identity and keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := agent.LoadConfig(*config)
	if err != nil {
		return nil
	}
	if reason := exitNoteReason(os.LookupEnv); reason != "" {
		_ = agentstats.WriteNote(c.LockFile, reason)
	}
	return nil
}

// exitNoteReason is the note to write for the verdict systemd gives in
// $SERVICE_RESULT. Without the variable (systemd before 232), or with "signal"
// (232 to 242), the verdict is unknown, a kill by the memory limit cannot be
// told from a crash, and the note says so instead of guessing.
func exitNoteReason(lookup func(string) (string, bool)) string {
	res, ok := lookup("SERVICE_RESULT")
	switch {
	case !ok:
		return agentstats.Undetectable
	case res == "oom-kill" || res == "resources":
		return agentstats.Limit
	case res == "signal":
		// systemd 232 to 242 sets SERVICE_RESULT but reports an OOM kill as
		// a plain "signal" (oom-kill came with 243). A kill by signal may be
		// the memory limit or anything else: unknown, and said so.
		return agentstats.Undetectable
	}
	return ""
}

// serviceCmd installs and controls the agent as a service.
func serviceCmd(args []string) error {
	const usage = "usage: agent service install|uninstall|start|stop|status -config agent.json"
	if len(args) == 0 {
		return errors.New(usage)
	}
	verb := args[0]
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	config := fs.String("config", "agent.json", "agent identity and keys")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, err := agent.LoadConfig(*config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ctl := service.New()
	switch verb {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cfg, err := filepath.Abs(*config)
		if err != nil {
			return err
		}
		spec := service.Spec{
			Name: c.ServiceName, Description: "IMAS agent",
			Executable: exe, Args: []string{"serve", "-config", cfg},
			// systemd tells "exit-note" why the service ended, so that the
			// next start can report a kill by the memory limit.
			StopPost: []string{exe, "exit-note", "-config", cfg},
		}
		l := c.ResolvedLimits()
		spec.Limits = &service.Limits{MemoryBytes: l.ServiceMemoryBytes, Tasks: l.ServiceTasks, CPUPercent: l.ServiceCPUPercent}
		if l.JobsTmpfsBytes > 0 && runtime.GOOS == "linux" {
			spec.JobsTmpfs = &service.Tmpfs{Path: c.JobDir, SizeBytes: l.JobsTmpfsBytes}
		}
		return ctl.Install(ctx, spec)
	case "uninstall":
		return ctl.Uninstall(ctx, c.ServiceName)
	case "start":
		return ctl.Start(ctx, c.ServiceName)
	case "stop":
		return ctl.Stop(ctx, c.ServiceName)
	case "status":
		st, err := ctl.Status(ctx, c.ServiceName)
		if err == nil {
			fmt.Println(st)
		}
		return err
	}
	return errors.New(usage)
}
