// Command agent runs jobs. In this first step the job comes from a file.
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
	if len(args) == 0 || args[0] != "run" {
		return errors.New("usage: agent run -config agent.json -job job.json -result result.json")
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
	res, err := agent.Run(ctx, c, record, agent.SelfExecutor, time.Now)
	if err != nil {
		_ = os.Remove(*result)
		return err
	}
	_, err = out.Write(res)
	return err
}

func child(in io.Reader, out io.Writer) error {
	var req actions.Request
	if err := json.NewDecoder(in).Decode(&req); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(actions.Run(context.Background(), req))
}
