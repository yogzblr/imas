package sqlx

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/actions"
)

// dsn returns the DSN of a real database. PostgreSQL is required in CI (which
// sets CI); SQL Server and MySQL run when their DSN is set.
func dsn(t *testing.T, driver string) string {
	t.Helper()
	env := map[string]string{Postgres: "IMAS_TEST_POSTGRES_DSN", SQLServer: "IMAS_TEST_MSSQL_DSN", MySQL: "IMAS_TEST_MYSQL_DSN"}[driver]
	d := os.Getenv(env)
	if d == "" {
		if driver == Postgres && os.Getenv("CI") != "" || requiredSQL(driver) {
			t.Fatalf("%s must be set in CI", env)
		}
		t.Skipf("%s is not set", env)
	}
	return d
}

// requiredSQL: CI says this driver's server must be there (IMAS_REQUIRE_SQL is
// a list, for example "mysql,sqlserver"), so a missing DSN fails the test
// instead of skipping it.
func requiredSQL(driver string) bool {
	for _, d := range strings.Split(os.Getenv("IMAS_REQUIRE_SQL"), ",") {
		if strings.TrimSpace(d) == driver {
			return true
		}
	}
	return false
}

func intp(n int) *int { return &n }

func TestInfer(t *testing.T) {
	cases := map[string]string{
		"postgres://u:p@h/db":                      Postgres,
		"postgresql://u@h/db?sslmode=require":      Postgres,
		"host=h user=u dbname=d":                   Postgres,
		"sqlserver://u:p@h:1433?database=d":        SQLServer,
		"server=h;user id=u;password=p;database=d": SQLServer,
		"u:p@tcp(h:3306)/db":                       MySQL,
		"u:p@unix(/tmp/s)/db":                      MySQL,
		"mysql://u@h/db":                           "",
		"nonsense":                                 "",
	}
	for in, want := range cases {
		if got := Infer(in); got != want {
			t.Errorf("Infer(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReturnsRows(t *testing.T) {
	yes := []string{"SELECT 1", "  select 1", "-- c\nSELECT 1", "/* c */ with x as (select 1) select * from x",
		"(select 1)", "SHOW tables", "EXEC sp_who", "INSERT INTO t VALUES (1) RETURNING id",
		"DELETE FROM t OUTPUT deleted.id WHERE a=1"}
	no := []string{"INSERT INTO t VALUES (1)", "update t set a=1", "CREATE TABLE t (a int)", "DROP TABLE t", "-- only a comment"}
	for _, q := range yes {
		if !returnsRows(q) {
			t.Errorf("%q should return rows", q)
		}
	}
	for _, q := range no {
		if returnsRows(q) {
			t.Errorf("%q should not return rows", q)
		}
	}
}

func TestBadInputRunsNothing(t *testing.T) {
	cases := []struct {
		name string
		a    Args
		want string
	}{
		{"no driver", Args{DSN: "nonsense", Query: "SELECT 1"}, "cannot tell the driver"},
		{"unknown driver", Args{Driver: "oracle", DSN: "x", Query: "SELECT 1"}, "unknown driver"},
		{"bad dsn", Args{Driver: Postgres, DSN: "postgres://u:%zz@h/d", Query: "SELECT 1"}, "not valid"},
		{"bad param", Args{Driver: Postgres, DSN: "postgres://u@127.0.0.1:1/d", Query: "SELECT $1", Params: []any{[]any{1}}}, "parameter 1"},
		{"bad number", Args{Driver: Postgres, DSN: "postgres://u@127.0.0.1:1/d", Query: "SELECT $1", Params: []any{json.Number("1e999")}}, "parameter 1"},
		{"empty query", Args{Driver: Postgres, DSN: "postgres://u@127.0.0.1:1/d", Query: "  "}, "query is empty"},
	}
	for _, c := range cases {
		_, err := Run(context.Background(), c.a)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

// Nothing a job puts in the DSN or the parameters comes back in an error.
func TestErrorsDoNotEchoSecrets(t *testing.T) {
	const pw = "Sup3rS3cretPw"
	cases := []Args{
		{DSN: "postgres://appuser:" + pw + "@127.0.0.1:1/db?sslmode=disable&connect_timeout=2", Query: "SELECT $1", Params: []any{"param-secret-value"}},
		{DSN: "host=127.0.0.1 port=1 user=appuser password=" + pw + " dbname=db sslmode=disable", Query: "SELECT 1"},
		{DSN: "appuser:" + pw + "@tcp(127.0.0.1:1)/db", Query: "SELECT ?", Params: []any{"param-secret-value"}},
		{DSN: "sqlserver://appuser:" + pw + "@127.0.0.1:1?database=db&connection+timeout=2", Query: "SELECT @p1", Params: []any{"param-secret-value"}},
		{DSN: "postgres://appuser:" + pw + "@127.0.0.1:1/db", Query: "INSERT INTO t VALUES ($1)", Params: []any{"param-secret-value"}},
	}
	for _, a := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		_, err := Run(ctx, a)
		cancel()
		if err == nil {
			t.Errorf("%.20s...: expected a connection error", a.DSN)
			continue
		}
		for _, s := range []string{pw, "param-secret-value", a.DSN} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("error echoes a secret (%q): %v", s, err)
			}
		}
	}
	// The same through the action, whose response is what gets logged.
	with, _ := json.Marshal(map[string]any{"dsn": cases[0].DSN, "query": "SELECT 1"})
	r := actions.Run(context.Background(), actions.Request{Action: "run_sql", With: with})
	if r.ExitCode == 0 || strings.Contains(r.Error, pw) {
		t.Errorf("action response: %+v", r)
	}
}

func TestPostgres(t *testing.T) {
	d := dsn(t, Postgres)
	ctx := context.Background()

	res, err := Run(ctx, Args{DSN: d, Query: "SELECT $1::int AS n, $2::text AS s, $3::bool AS b, $4::float8 AS f, NULL AS nothing",
		Params: []any{json.Number("42"), "it's; DROP TABLE x;--", true, json.Number("1.5")}})
	if err != nil {
		t.Fatal(err)
	}
	if res.RowCount == nil || *res.RowCount != 1 {
		t.Fatalf("result %+v", res)
	}
	row := res.Rows[0]
	if row["n"] != int64(42) || row["s"] != "it's; DROP TABLE x;--" || row["b"] != true || row["f"] != 1.5 || row["nothing"] != nil {
		t.Errorf("row = %#v", row)
	}

	// A statement without rows reports rows_affected, and a bound value is
	// data, not SQL.
	table := fmt.Sprintf("imas_b_test_%d", time.Now().UnixNano())
	for _, q := range []string{"CREATE TABLE " + table + " (a text)"} {
		if _, err := Run(ctx, Args{DSN: d, Query: q}); err != nil {
			t.Fatal(err)
		}
	}
	defer Run(ctx, Args{DSN: d, Query: "DROP TABLE IF EXISTS " + table})
	evil := "x'); DROP TABLE " + table + "; --"
	res, err = Run(ctx, Args{DSN: d, Query: "INSERT INTO " + table + " (a) VALUES ($1), ($2)", Params: []any{evil, "y"}})
	if err != nil || res.RowsAffected == nil || *res.RowsAffected != 2 || res.RowCount != nil {
		t.Fatalf("insert: %v %+v", err, res)
	}
	res, err = Run(ctx, Args{DSN: d, Query: "SELECT a FROM " + table + " ORDER BY a"})
	got := map[any]bool{}
	for _, r := range res.Rows {
		got[r["a"]] = true
	}
	if err != nil || *res.RowCount != 2 || !got["y"] || !got[evil] {
		t.Fatalf("select: %v %+v", err, res)
	}
	res, err = Run(ctx, Args{DSN: d, Query: "DELETE FROM " + table + " WHERE a = $1 RETURNING a", Params: []any{"y"}})
	if err != nil || *res.RowCount != 1 {
		t.Fatalf("returning: %v %+v", err, res)
	}

	// Types that are not JSON as they come.
	res, err = Run(ctx, Args{DSN: d, Query: "SELECT now() AS ts, '\\xdeadbeef'::bytea AS raw, 1.25::numeric AS dec, 'NaN'::float8 AS nan, '{\"a\":1}'::jsonb AS doc, 1 AS x, 2 AS x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(res); err != nil {
		t.Errorf("result is not JSON: %v", err)
	}
	if _, ok := res.Rows[0]["x_2"]; !ok {
		t.Errorf("duplicate column names not made unique: %#v", res.Rows[0])
	}
	if _, err := time.Parse(time.RFC3339Nano, res.Rows[0]["ts"].(string)); err != nil {
		t.Errorf("ts: %v", err)
	}
}

func TestPostgresCapsAndDeadline(t *testing.T) {
	d := dsn(t, Postgres)
	res, err := Run(context.Background(), Args{DSN: d, Query: "SELECT i FROM generate_series(1, 1000) AS i", MaxRows: 10})
	if err != nil || !res.Truncated || len(res.Rows) != 10 || *res.RowCount != 10 {
		t.Errorf("row cap: %v %+v", err, res)
	}
	res, err = Run(context.Background(), Args{DSN: d, Query: "SELECT repeat('x', 1000) AS s FROM generate_series(1, 100)", MaxBytes: 5000})
	if err != nil || !res.Truncated || len(res.Rows) == 0 || len(res.Rows) > 5 {
		t.Errorf("byte cap: %v rows=%d truncated=%v", err, len(res.Rows), res.Truncated)
	}
	if b, _ := json.Marshal(res.Rows); len(b) > 5000 {
		t.Errorf("rows are %d bytes, cap 5000", len(b))
	}
	// The job deadline ends a long statement.
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = Run(ctx, Args{DSN: d, Query: "SELECT pg_sleep(30)"})
	if err == nil || !strings.Contains(err.Error(), "timed out") || time.Since(start) > 10*time.Second {
		t.Errorf("deadline: %v after %v", err, time.Since(start))
	}
}

func TestPostgresErrorsAreReported(t *testing.T) {
	d := dsn(t, Postgres)
	_, err := Run(context.Background(), Args{DSN: d, Query: "SELECT * FROM no_such_table_here"})
	if err == nil || !strings.Contains(err.Error(), "no_such_table_here") {
		t.Errorf("a SQL error must say what failed: %v", err)
	}
}

func TestMySQL(t *testing.T) {
	d := dsn(t, MySQL)
	res, err := Run(context.Background(), Args{DSN: d, Query: "SELECT ? AS n, ? AS s", Params: []any{json.Number("7"), "x"}})
	if err != nil || *res.RowCount != 1 || res.Rows[0]["s"] != "x" {
		t.Fatalf("%v %+v", err, res)
	}
}

// Against a real SQL Server: a refused login and a failed query must not echo
// the password (the wrong one tried, or the real one), the parameter or the
// DSN, in the error or in the action's response.
func TestSQLServerErrorsDoNotEchoSecrets(t *testing.T) {
	d := dsn(t, SQLServer)
	u, err := url.Parse(d)
	if err != nil || u.User == nil {
		t.Skip("the DSN is not a URL with a user")
	}
	realPw, _ := u.User.Password()
	const bad = "Wr0ngPw-not-the-real-one"
	wrong := *u
	wrong.User = url.UserPassword(u.User.Username(), bad)
	const param = "param-secret-value"
	cases := []struct {
		name string
		a    Args
	}{
		{"bad login", Args{DSN: wrong.String(), Query: "SELECT @p1", Params: []any{param}}},
		{"bad query", Args{DSN: d, Query: "SELECT * FROM imas_no_such_table WHERE x = @p1", Params: []any{param}}},
	}
	for _, c := range cases {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, err := Run(ctx, c.a)
		cancel()
		if err == nil {
			t.Errorf("%s: expected an error", c.name)
			continue
		}
		for _, s := range []string{bad, realPw, param, c.a.DSN} {
			if s != "" && strings.Contains(err.Error(), s) {
				t.Errorf("%s: the error echoes a secret (%q): %v", c.name, s, err)
			}
		}
		with, _ := json.Marshal(map[string]any{"dsn": c.a.DSN, "query": c.a.Query, "params": c.a.Params})
		r := actions.Run(context.Background(), actions.Request{Action: "run_sql", With: with})
		if r.ExitCode == 0 {
			t.Errorf("%s: the action succeeded", c.name)
		}
		for _, s := range []string{bad, realPw, param} {
			if s != "" && strings.Contains(r.Error, s) {
				t.Errorf("%s: the response echoes a secret (%q): %s", c.name, s, r.Error)
			}
		}
	}
}

func TestSQLServer(t *testing.T) {
	d := dsn(t, SQLServer)
	res, err := Run(context.Background(), Args{DSN: d, Query: "SELECT @p1 AS n, @p2 AS s", Params: []any{json.Number("7"), "x"}})
	if err != nil || *res.RowCount != 1 || res.Rows[0]["s"] != "x" {
		t.Fatalf("%v %+v", err, res)
	}
}
