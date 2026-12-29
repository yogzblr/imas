// Command updater replaces the agent binary from a signed, sealed release
// manifest (build step 11). It runs once per update and exits.
//
//	updater apply   -config updater.json -update update.json [-lock-timeout d] [-health-timeout d]
//	updater recover -config updater.json
//	updater version
//
// The binary comes from the repository named in updater.json; an update record
// never names a location.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/yogzblr/imas/v2/internal/envelope"
	"github.com/yogzblr/imas/v2/internal/service"
	"github.com/yogzblr/imas/v2/internal/updater"
	"github.com/yogzblr/imas/v2/internal/version"
)

const usage = "usage: updater apply -config updater.json -update update.json | updater recover -config updater.json | updater version"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, service.New())
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "updater:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer, svc service.Controller) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "version":
		_, err := fmt.Fprintln(stdout, version.Version)
		return err
	case "apply", "recover":
	default:
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	config := fs.String("config", "updater.json", "the updater's configuration")
	update := fs.String("update", "", "update.v1 record (apply)")
	lockWait := fs.Duration("lock-timeout", updater.DefaultLockTimeout, "how long to wait for running jobs to end")
	healthWait := fs.Duration("health-timeout", updater.DefaultHealthTimeout, "how long the new agent has to report health; at most the default")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(usage)
	}
	if *healthWait <= 0 || *healthWait > updater.DefaultHealthTimeout || *lockWait <= 0 {
		return fmt.Errorf("-health-timeout must be between 1ns and %s and -lock-timeout positive", updater.DefaultHealthTimeout)
	}
	cfg, err := updater.LoadConfig(*config)
	if err != nil {
		return err
	}
	u := &updater.Updater{
		Cfg: cfg, Svc: svc, Now: time.Now,
		Log:           slog.New(slog.NewJSONHandler(os.Stderr, nil)),
		HealthTimeout: *healthWait, LockTimeout: *lockWait,
	}
	if args[0] == "recover" {
		return u.Recover(ctx)
	}
	if *update == "" {
		return errors.New("apply needs -update")
	}
	f, err := os.Open(*update)
	if err != nil {
		return err
	}
	defer f.Close()
	record, err := io.ReadAll(io.LimitReader(f, envelope.MaxRecord+1))
	if err != nil {
		return err
	}
	res, err := u.Apply(ctx, record)
	if err != nil {
		return err
	}
	if res.Updated {
		_, err = fmt.Fprintf(stdout, "updated %s -> %s\n", res.From, res.To)
	} else {
		_, err = fmt.Fprintf(stdout, "already at %s\n", res.To)
	}
	return err
}
