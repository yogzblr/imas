package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/yogzblr/imas/v2/internal/envelope"
)

func init() { register("result", "[-backend backend.json] [-in result.json]", result) }

func result(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("result", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	in := fs.String("in", "result.json", "job-result.v1 record")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	r, body, err := envelope.OpenResult(data, b.AgentSignPub, b.ResultPrivate)
	if err != nil {
		return err
	}
	view, err := json.MarshalIndent(map[string]any{
		"job_id": r.JobID, "type": r.Type, "status": r.Status, "reason": r.Reason,
		"exit_code": r.ExitCode, "truncated": r.Truncated, "body": json.RawMessage(body),
	}, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, string(view))
	return err
}
