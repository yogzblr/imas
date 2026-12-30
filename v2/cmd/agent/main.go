// Command agent runs jobs. Until service mode is built, a job comes from a file.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/agent"
	"github.com/yogzblr/imas/v2/internal/joblog"
	"github.com/yogzblr/imas/v2/internal/secret"
	"github.com/yogzblr/imas/v2/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 1 && args[0] == agent.ChildCommand {
		return child(os.Stdin, os.Stdout)
	}
	const usage = "usage: agent run -config agent.json -job job.json -result result.json | agent serve -config agent.json | agent service install|uninstall|start|stop|status -config agent.json | agent selftest -config agent.json | agent version"
	switch {
	case len(args) > 0 && args[0] == "serve":
		return serveCmd(args[1:])
	case len(args) > 0 && args[0] == "service":
		return serviceCmd(args[1:])
	case len(args) == 1 && args[0] == "version":
		fmt.Println(version.Version)
		return nil
	case len(args) > 0 && args[0] == "selftest":
		return selftest(args[1:])
	case len(args) == 0 || args[0] != "run":
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	config := fs.String("config", "agent.json", "agent identity and keys")
	job := fs.String("job", "", "job.v1 record to run")
	result := fs.String("result", "result.json", "where to write the job-result.v1 record")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, err := agent.LoadConfig(*config)
	if err != nil {
		return err
	}
	f, err := os.Open(*job)
	if err != nil {
		return err
	}
	defer f.Close()
	record, err := io.ReadAll(io.LimitReader(f, 5_000_001))
	if err != nil {
		return err
	}
	// Open the result file first, so a job is not run when its result
	// could not be written.
	out, err := os.OpenFile(*result, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := joblog.New(os.Stderr, "", 0, &secret.Masker{})
	start := time.Now()
	res, err := agent.Run(ctx, c, record, agent.SelfExecutor, time.Now)
	log.Log(joblog.Event{Scope: joblog.ScopeAgent, Phase: joblog.Completed, Duration: time.Since(start), Err: err})
	if err != nil {
		// Windows cannot remove an open file.
		out.Close()
		_ = os.Remove(*result)
		return err
	}
	_, err = out.Write(res)
	return err
}

func selftest(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	config := fs.String("config", "agent.json", "agent identity and keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := agent.LoadConfig(*config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := agent.SelfTest(ctx, c, agent.SelfExecutor); err != nil {
		return fmt.Errorf("selftest: %w", err)
	}
	fmt.Println("ok")
	return nil
}

// child runs one action. The request is the first JSON value on stdin, and
// stdin stays open: when it ends, the core wants the
// action stopped, so the context is cancelled and the action answers with what
// it has. This also stops the action if the core dies.
func child(in io.Reader, out io.Writer) error {
	dec := json.NewDecoder(in)
	var req actions.Request
	if err := dec.Decode(&req); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = io.Copy(io.Discard, io.MultiReader(dec.Buffered(), in))
		cancel()
	}()
	return json.NewEncoder(out).Encode(actions.Run(ctx, req))
}
