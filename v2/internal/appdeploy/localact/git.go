package localact

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/transport/http"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/appdeploy/safearc"
)

type gitAuth struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type gitArgs struct {
	Repo  string   `json:"repo"`
	Dest  string   `json:"dest"`
	Ref   string   `json:"ref,omitempty"`
	Depth int      `json:"depth,omitempty"`
	Auth  *gitAuth `json:"auth,omitempty"`

	// allowAnyURL is for tests with a local repository; it is not a field
	// of the workflow.
	allowAnyURL bool
}

func init() {
	register("git", []string{"repo", "dest"}, func(ctx context.Context, env registry.Env, a gitArgs) (registry.Output, error) {
		return runGit(ctx, env, a)
	})
}

// runGit uses go-git: no git binary, and nothing from the host's git config.
func runGit(ctx context.Context, env registry.Env, a gitArgs) (registry.Output, error) {
	if !a.allowAnyURL && !strings.HasPrefix(a.Repo, "https://") {
		return registry.Output{}, errors.New("git: repo must be an https URL")
	}
	dest, err := writeTo(env, a.Dest)
	if err != nil {
		return registry.Output{}, fmt.Errorf("git: dest: %w", err)
	}
	if entries, err := os.ReadDir(dest); err == nil && len(entries) > 0 {
		return registry.Output{}, errors.New("git: dest is not empty")
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return registry.Output{}, fmt.Errorf("git: %w", err)
	}
	depth := a.Depth
	if depth == 0 {
		depth = 1
	}
	if depth < 0 {
		return registry.Output{}, errors.New("git: depth must be 1 or more")
	}
	var auth *http.BasicAuth
	if a.Auth != nil {
		env.Mask.Add(a.Auth.Password)
		auth = &http.BasicAuth{Username: a.Auth.Username, Password: a.Auth.Password}
	}
	fail := func(what string) (registry.Output, error) {
		_ = os.RemoveAll(dest) // leave nothing half-made
		return registry.Output{}, fmt.Errorf("git: %s", what)
	}
	var repo *git.Repository
	if plumbing.IsHash(a.Ref) && (len(a.Ref) == 40 || len(a.Ref) == 64) {
		// A commit by hash: fetch it alone, then check it out.
		repo, err = git.PlainInit(dest, false)
		if err == nil {
			_, err = repo.CreateRemote(&gitconfig.RemoteConfig{Name: "origin", URLs: []string{a.Repo}})
		}
		if err != nil {
			return fail("cannot start")
		}
		ferr := repo.FetchContext(ctx, &git.FetchOptions{RemoteName: "origin", Auth: auth, Depth: depth, Tags: git.NoTags,
			RefSpecs: []gitconfig.RefSpec{gitconfig.RefSpec("+" + a.Ref + ":refs/imas/pin")}})
		if ferr != nil && !errors.Is(ferr, git.NoErrAlreadyUpToDate) {
			// A server may refuse to serve a commit by hash; take the branches.
			ferr = repo.FetchContext(ctx, &git.FetchOptions{RemoteName: "origin", Auth: auth, Tags: git.NoTags,
				RefSpecs: []gitconfig.RefSpec{"+refs/heads/*:refs/imas/heads/*"}})
			if ferr != nil && !errors.Is(ferr, git.NoErrAlreadyUpToDate) {
				return fail("fetch failed")
			}
		}
		if _, err := repo.CommitObject(plumbing.NewHash(a.Ref)); err != nil {
			return fail("the commit is not in the repository")
		}
		wt, err := repo.Worktree()
		if err == nil {
			err = wt.Checkout(&git.CheckoutOptions{Hash: plumbing.NewHash(a.Ref), Force: true})
		}
		if err != nil {
			return fail("checkout failed")
		}
	} else {
		opts := &git.CloneOptions{URL: a.Repo, Auth: auth, Depth: depth, Tags: git.NoTags, SingleBranch: true}
		switch {
		case a.Ref == "":
		case strings.HasPrefix(a.Ref, "refs/"):
			opts.ReferenceName = plumbing.ReferenceName(a.Ref)
		default:
			opts.ReferenceName = plumbing.NewBranchReferenceName(a.Ref)
		}
		repo, err = git.PlainCloneContext(ctx, dest, false, opts)
		if err != nil && a.Ref != "" && !strings.HasPrefix(a.Ref, "refs/") && ctx.Err() == nil {
			// Not a branch: try it as a tag.
			_ = os.RemoveAll(dest)
			_ = os.MkdirAll(dest, 0o755)
			opts.ReferenceName = plumbing.NewTagReferenceName(a.Ref)
			repo, err = git.PlainCloneContext(ctx, dest, false, opts)
		}
		if err != nil {
			if ctx.Err() != nil {
				_ = os.RemoveAll(dest)
				return registry.Output{}, ctx.Err()
			}
			return fail("clone failed")
		}
	}
	head, err := repo.Head()
	if err != nil {
		return fail("no commit checked out")
	}
	// The links of a repository are someone else's, like those of an archive.
	if err := safearc.CheckLinks(dest); err != nil {
		return fail(err.Error())
	}
	env.Trees.Add(dest)
	return jsonOutput(map[string]any{"commit": head.Hash().String(), "dest": dest})
}
