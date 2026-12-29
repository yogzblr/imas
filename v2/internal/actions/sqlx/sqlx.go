// Package sqlx is the "run_sql" action, also used by appdeploy. Stream B
// implements Run (step 6).
package sqlx

import (
	"context"
	"encoding/json"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/notbuilt"
)

// Drivers.
const (
	Postgres  = "postgres"
	SQLServer = "sqlserver"
	MySQL     = "mysql"
)

// Args matches schemas/action-run_sql.json.
type Args struct {
	// Driver is inferred from the DSN when empty.
	Driver string `json:"driver,omitempty"`
	DSN    string `json:"dsn"`
	Query  string `json:"query"`
	// Params are bound to the query's placeholders, never spliced into it.
	// Numbers arrive as json.Number.
	Params   []any `json:"params,omitempty"`
	MaxRows  int   `json:"max_rows,omitempty"`
	MaxBytes int   `json:"max_bytes,omitempty"`
}

// Result has Rows and RowCount for a query, and RowsAffected otherwise.
type Result struct {
	Rows         []map[string]any `json:"rows,omitempty"`
	RowCount     *int             `json:"row_count,omitempty"`
	RowsAffected *int64           `json:"rows_affected,omitempty"`
	Truncated    bool             `json:"truncated,omitempty"`
	DurationMS   int64            `json:"duration_ms"`
}

// Run executes the statement. The job deadline is ctx. Errors must not echo the
// DSN or parameters.
func Run(ctx context.Context, a Args) (Result, error) {
	return Result{}, notbuilt.Error("run_sql")
}

func init() { actions.Register("run_sql", action) }

func action(ctx context.Context, req actions.Request) actions.Response {
	var a Args
	if err := actions.Decode(req.With, &a); err != nil {
		return actions.Fail(err)
	}
	res, err := Run(ctx, a)
	if err != nil {
		return actions.Fail(err)
	}
	out, err := json.Marshal(res)
	if err != nil {
		return actions.Fail(err)
	}
	return actions.Response{Output: out}
}
