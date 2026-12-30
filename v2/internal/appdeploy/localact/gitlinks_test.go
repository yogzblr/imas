package localact

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// A repository with a link that leads out of the checkout is refused.
func TestGitRefusesLinksLeavingDest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating links needs a privilege")
	}
	for name, tc := range map[string]struct {
		target string
		ok     bool
	}{"relative": {target: "../../victim"}, "absolute": {target: "/etc"}, "inside": {target: "f", ok: true}} {
		t.Run(name, func(t *testing.T) {
			src := t.TempDir()
			r, err := git.PlainInit(src, false)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(filepath.Join(src, "f"), []byte("x"), 0o600)
			if err := os.Symlink(tc.target, filepath.Join(src, "conf")); err != nil {
				t.Fatal(err)
			}
			wt, _ := r.Worktree()
			wt.Add("f")
			wt.Add("conf")
			if _, err := wt.Commit("m", &git.CommitOptions{Author: &object.Signature{Name: "a", When: time.Unix(1, 0)}}); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "a", "co")
			_, err = runGit(context.Background(), registry.Env{Mask: &secret.Masker{}}, gitArgs{Repo: src, Dest: dest, allowAnyURL: true})
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v", err)
			}
			if _, serr := os.Lstat(dest); !tc.ok && serr == nil {
				t.Error("the checkout was left behind")
			}
		})
	}
}
