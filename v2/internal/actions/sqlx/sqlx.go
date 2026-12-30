// Package sqlx is the "run_sql" action, also used by appdeploy.
//
// PostgreSQL (pgx), SQL Server (go-mssqldb) and MySQL (go-sql-driver/mysql),
// all pure Go. Parameters are bound, never spliced into the query. Whether the
// connection is encrypted is the DSN's business (sslmode, encrypt, tls): the
// action neither adds nor removes it.
package sqlx

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"  // registers "pgx"
	_ "github.com/microsoft/go-mssqldb" // registers "sqlserver"
	"github.com/microsoft/go-mssqldb/msdsn"

	"github.com/yogzblr/imas/v2/internal/actions"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// Drivers.
const (
	Postgres  = "postgres"
	SQLServer = "sqlserver"
	MySQL     = "mysql"
)

// Defaults for the caps; the schema bounds what a job may ask for.
const (
	DefaultMaxRows  = 1000
	DefaultMaxBytes = 1 << 20
	AbsMaxRows      = 100000
	AbsMaxBytes     = 1 << 20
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
	start := time.Now()
	res, err := run(ctx, a)
	res.DurationMS = time.Since(start).Milliseconds()
	return res, err
}

func run(ctx context.Context, a Args) (res Result, err error) {
	var m secret.Masker
	m.Add(a.DSN)
	m.Add(dsnSecrets(a.DSN)...)
	for _, p := range a.Params {
		if s, ok := p.(string); ok && len(s) >= 4 {
			m.Add(s)
		}
	}
	// Every error leaves through the masker: a driver may quote the DSN, the
	// password or a bound value.
	defer func() {
		if err != nil {
			err = errors.New(m.String(err.Error()))
		}
	}()

	drv := a.Driver
	if drv == "" {
		if drv = Infer(a.DSN); drv == "" {
			return res, errors.New("run_sql: cannot tell the driver from the DSN; set driver")
		}
	}
	name, err := validateDSN(drv, a.DSN)
	if err != nil {
		return res, err
	}
	if strings.TrimSpace(a.Query) == "" {
		return res, errors.New("run_sql: query is empty")
	}
	params, err := bindParams(a.Params)
	if err != nil {
		return res, err
	}
	maxRows, maxBytes := a.MaxRows, a.MaxBytes
	if maxRows <= 0 {
		maxRows = DefaultMaxRows
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	maxRows, maxBytes = min(maxRows, AbsMaxRows), min(maxBytes, AbsMaxBytes)

	db, err := sql.Open(name, a.DSN)
	if err != nil {
		return res, errors.New("run_sql: cannot open the database")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if !returnsRows(a.Query) {
		r, err := db.ExecContext(ctx, a.Query, params...)
		if err != nil {
			return res, wrap(ctx, "execute", err)
		}
		n, err := r.RowsAffected()
		if err != nil {
			// The driver cannot say; the statement did run.
			return res, nil
		}
		res.RowsAffected = &n
		return res, nil
	}
	rows, err := db.QueryContext(ctx, a.Query, params...)
	if err != nil {
		return res, wrap(ctx, "query", err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return res, wrap(ctx, "query", err)
	}
	names := uniqueNames(cols)
	res.Rows = []map[string]any{}
	size := 2
	for rows.Next() {
		if len(res.Rows) >= maxRows {
			res.Truncated = true
			break
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return res, wrap(ctx, "read a row", err)
		}
		row := make(map[string]any, len(cols))
		for i, v := range vals {
			row[names[i]] = jsonValue(v)
		}
		b, err := json.Marshal(row)
		if err != nil {
			return res, errors.New("run_sql: a row cannot be encoded as JSON")
		}
		if size += len(b) + 1; size > maxBytes {
			res.Truncated = true
			break
		}
		res.Rows = append(res.Rows, row)
	}
	if !res.Truncated {
		if err := rows.Err(); err != nil {
			return res, wrap(ctx, "read rows", err)
		}
	}
	n := len(res.Rows)
	res.RowCount = &n
	return res, nil
}

func wrap(ctx context.Context, what string, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return errors.New("run_sql: timed out")
	case errors.Is(ctx.Err(), context.Canceled):
		return errors.New("run_sql: cancelled")
	}
	return fmt.Errorf("run_sql: cannot %s: %w", what, err)
}

// Infer names the driver a DSN is for, or returns "".
func Infer(dsn string) string {
	l := strings.ToLower(strings.TrimSpace(dsn))
	switch {
	case strings.HasPrefix(l, "postgres://"), strings.HasPrefix(l, "postgresql://"):
		return Postgres
	case strings.HasPrefix(l, "sqlserver://"), strings.HasPrefix(l, "mssql://"):
		return SQLServer
	case strings.HasPrefix(l, "mysql://"):
		return "" // not a go-sql-driver form
	case strings.Contains(l, "@tcp(") || strings.Contains(l, "@unix(") || strings.Contains(l, "@(") ||
		strings.Contains(l, "@pipe("):
		return MySQL
	case strings.Contains(l, "server=") && (strings.Contains(l, "user id=") || strings.Contains(l, "database=")):
		return SQLServer
	case strings.Contains(l, "host=") || strings.Contains(l, "dbname="):
		return Postgres
	}
	return ""
}

// validateDSN parses the DSN with the driver's own parser, so a malformed DSN
// fails here with a fixed message instead of the driver's text, and returns the
// name to open it under.
func validateDSN(drv, dsn string) (string, error) {
	var err error
	var name string
	switch drv {
	case Postgres:
		name = "pgx"
		_, err = pgx.ParseConfig(dsn)
	case SQLServer:
		name = "sqlserver"
		_, err = msdsn.Parse(dsn)
	case MySQL:
		name = "mysql"
		var cfg *mysql.Config
		if cfg, err = mysql.ParseDSN(dsn); err == nil && cfg.AllowAllFiles {
			// It lets the server ask for any file the agent can read.
			return "", errors.New("run_sql: allowAllFiles is not allowed in a DSN")
		}
	default:
		return "", fmt.Errorf("run_sql: unknown driver %q", drv)
	}
	if err != nil {
		return "", fmt.Errorf("run_sql: the DSN is not valid for %s", drv)
	}
	return name, nil
}

// dsnSecrets pulls out the parts of a DSN that must never be echoed: the
// password and anything key=value that looks like one.
func dsnSecrets(dsn string) []string {
	var out []string
	add := func(s string) {
		if len(s) >= 3 {
			out = append(out, s)
		}
	}
	if u, err := url.Parse(dsn); err == nil && u.User != nil {
		if p, ok := u.User.Password(); ok {
			add(p)
		}
	}
	if i := strings.Index(dsn, "@"); i > 0 && !strings.Contains(dsn[:i], "://") {
		// user:password@tcp(...)
		if j := strings.Index(dsn[:i], ":"); j >= 0 {
			add(dsn[j+1 : i])
		}
	}
	for _, f := range strings.FieldsFunc(dsn, func(r rune) bool { return r == ' ' || r == ';' || r == '&' || r == '?' }) {
		k, v, ok := strings.Cut(f, "=")
		if ok && strings.Contains(strings.ToLower(k), "pass") || ok && strings.EqualFold(k, "pwd") {
			add(strings.Trim(v, "'"))
		}
	}
	return out
}

// bindParams turns JSON scalars into driver values.
func bindParams(in []any) ([]any, error) {
	out := make([]any, len(in))
	for i, p := range in {
		switch v := p.(type) {
		case nil, string, bool:
			out[i] = v
		case json.Number:
			if n, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
				out[i] = n
			} else if f, err := strconv.ParseFloat(v.String(), 64); err == nil && !math.IsInf(f, 0) {
				out[i] = f
			} else {
				return nil, fmt.Errorf("run_sql: parameter %d is not a valid number", i+1)
			}
		case int:
			out[i] = int64(v)
		case int64, float64:
			out[i] = v
		default:
			return nil, fmt.Errorf("run_sql: parameter %d must be a string, number, boolean or null", i+1)
		}
	}
	return out, nil
}

// returnsRows decides between Query and Exec from the first keyword, skipping
// comments and parentheses, and from RETURNING or OUTPUT clauses. A statement
// that is wrongly taken for a query still runs; it reports row_count 0.
func returnsRows(q string) bool {
	s := q
	for {
		s = strings.TrimLeft(s, " \t\r\n\ufeff(")
		switch {
		case strings.HasPrefix(s, "--"):
			if i := strings.IndexByte(s, '\n'); i >= 0 {
				s = s[i+1:]
				continue
			}
			return false
		case strings.HasPrefix(s, "/*"):
			if i := strings.Index(s, "*/"); i >= 0 {
				s = s[i+2:]
				continue
			}
			return false
		}
		break
	}
	end := strings.IndexFunc(s, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') })
	if end < 0 {
		end = len(s)
	}
	switch strings.ToUpper(s[:end]) {
	case "SELECT", "WITH", "SHOW", "EXPLAIN", "VALUES", "DESCRIBE", "DESC", "TABLE", "EXEC", "EXECUTE", "CALL":
		return true
	}
	u := strings.ToUpper(q)
	return strings.Contains(u, " RETURNING ") || strings.Contains(u, "\nRETURNING ") || strings.Contains(u, " OUTPUT ")
}

func uniqueNames(cols []string) []string {
	seen := map[string]int{}
	out := make([]string, len(cols))
	for i, c := range cols {
		if c == "" {
			c = "column" + strconv.Itoa(i+1)
		}
		seen[c]++
		if n := seen[c]; n > 1 {
			c = c + "_" + strconv.Itoa(n)
		}
		out[i] = c
	}
	return out
}

// jsonValue makes a driver value safe for JSON.
func jsonValue(v any) any {
	switch x := v.(type) {
	case nil, bool, int64, string:
		return x
	case []byte:
		if utf8.Valid(x) {
			return string(x)
		}
		return base64.StdEncoding.EncodeToString(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return strconv.FormatFloat(x, 'g', -1, 64)
		}
		return x
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case driver.Valuer:
		if d, err := x.Value(); err == nil {
			return jsonValue(d)
		}
	}
	return fmt.Sprint(v)
}

func init() { actions.Register("run_sql", action) }

func action(ctx context.Context, req actions.Request) actions.Response {
	var a Args
	if err := actions.Decode(req.With, &a); err != nil {
		return actions.Fail(fmt.Errorf("run_sql: %w", err))
	}
	res, err := Run(ctx, a)
	if err != nil {
		return actions.Fail(err)
	}
	out, err := json.Marshal(res)
	if err != nil {
		return actions.Fail(err)
	}
	return actions.Response{Output: out, Truncated: res.Truncated}
}
