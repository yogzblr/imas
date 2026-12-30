package localact

import (
	"context"
	"fmt"

	"github.com/yogzblr/imas/v2/internal/actions/httpx"
	"github.com/yogzblr/imas/v2/internal/actions/sqlx"
	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

// http and run_sql are the agent's own actions, the same code (stream B). The
// step's with is that action's arguments; its result is the step's output.

func init() {
	register("http", []string{"url"}, func(ctx context.Context, env registry.Env, a httpx.Args) (registry.Output, error) {
		for _, v := range a.Headers {
			env.Mask.Add(v) // a header value is likely a credential
		}
		res, err := httpx.Run(ctx, a)
		if res.Truncated {
			res.Body = env.Mask.TrimCut(res.Body)
		}
		out, jerr := jsonOutput(res)
		if err != nil {
			return out, err
		}
		if jerr != nil {
			return out, fmt.Errorf("http: %w", jerr)
		}
		return out, nil
	})
	register("run_sql", []string{"query"}, func(ctx context.Context, env registry.Env, a sqlx.Args) (registry.Output, error) {
		env.Mask.Add(a.DSN)
		res, err := sqlx.Run(ctx, a)
		out, jerr := jsonOutput(res)
		if err != nil {
			return out, err
		}
		if jerr != nil {
			return out, fmt.Errorf("run_sql: %w", jerr)
		}
		return out, nil
	})
}
