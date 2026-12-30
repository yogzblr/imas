package localact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

func linkArchive(links ...[2]string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, l := range links {
		tw.WriteHeader(&tar.Header{Name: l[0], Typeflag: tar.TypeSymlink, Linkname: l[1], Mode: 0o777})
	}
	tw.Close()
	zw.Close()
	return b.Bytes()
}

// The review's proof: chained links let a later config-patch write outside the
// destination of "file unarchive".
func TestUnarchiveLinkChainCannotEscape(t *testing.T) {
	if err := os.Symlink("x", filepath.Join(t.TempDir(), "l")); err != nil {
		t.Skip("cannot make symbolic links here:", err)
	}
	top := t.TempDir()
	bundle, dest := filepath.Join(top, "bundle"), filepath.Join(top, "srv", "app")
	os.MkdirAll(bundle, 0o755)
	os.MkdirAll(filepath.Join(top, "srv"), 0o755)
	victim := filepath.Join(top, "srv", "victim.conf")
	os.WriteFile(victim, []byte("k: original\n"), 0o644)
	os.WriteFile(filepath.Join(bundle, "rel.tar.gz"), linkArchive([2]string{"a", "."}, [2]string{"up1", "a/.."}), 0o644)
	env := registry.Env{ManifestDir: bundle, Mask: &secret.Masker{}, Trees: &registry.Trees{}}

	if _, err := runFile(context.Background(), env, fileArgs{Action: "unarchive", Src: "rel.tar.gz", Dest: dest}); err == nil {
		t.Error("the archive was accepted")
	}
	_, err := runPatch(context.Background(), env, patchArgs{File: dest + "/up1/victim.conf", Format: "yaml",
		Operations: []patchOp{{Path: "k", Value: json.RawMessage(`"overwritten"`)}}})
	if err == nil {
		t.Error("config-patch through the chain succeeded")
	}
	if b, _ := os.ReadFile(victim); string(b) != "k: original\n" {
		t.Errorf("the file outside dest is now %q", b)
	}
}

// A link that leads out of an unarchived tree, however it came to be there, is
// not written through by a later step.
func TestLaterStepsDoNotWriteOutOfAnUnarchivedTree(t *testing.T) {
	if err := os.Symlink("x", filepath.Join(t.TempDir(), "l")); err != nil {
		t.Skip("cannot make symbolic links here:", err)
	}
	ctx := context.Background()
	top := t.TempDir()
	bundle, dest, outside := filepath.Join(top, "bundle"), filepath.Join(top, "app"), filepath.Join(top, "outside")
	for _, d := range []string{bundle, outside} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(bundle, "rel.tar.gz"), linkArchive(), 0o644)
	os.WriteFile(filepath.Join(bundle, "new"), []byte("new"), 0o644)
	victim := filepath.Join(outside, "victim.yaml")
	os.WriteFile(victim, []byte("k: original\n"), 0o644)
	env := registry.Env{ManifestDir: bundle, Mask: &secret.Masker{}, Trees: &registry.Trees{}}
	if _, err := runFile(ctx, env, fileArgs{Action: "unarchive", Src: "rel.tar.gz", Dest: dest}); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dest, "out")); err != nil {
		t.Fatal(err)
	}
	through := filepath.Join(dest, "out", "victim.yaml")
	render := WithRendering(ctx, Rendering{Render: func(s string, _ map[string]any) (string, error) { return s, nil }})

	steps := map[string]func() error{
		"config-patch": func() error {
			_, err := runPatch(ctx, env, patchArgs{File: through, Format: "yaml",
				Operations: []patchOp{{Path: "k", Value: json.RawMessage(`"overwritten"`)}}})
			return err
		},
		"template": func() error {
			_, err := runTemplate(render, env, templateArgs{Src: "new", Dest: through})
			return err
		},
		"copy": func() error {
			_, err := runFile(ctx, env, fileArgs{Action: "copy", Src: "new", Dest: through})
			return err
		},
		"mkdir": func() error {
			_, err := runFile(ctx, env, fileArgs{Action: "mkdir", Path: filepath.Join(dest, "out", "dir")})
			return err
		},
		"chmod": func() error {
			_, err := runFile(ctx, env, fileArgs{Action: "chmod", Path: through, Mode: "0600"})
			return err
		},
		"remove": func() error {
			_, err := runFile(ctx, env, fileArgs{Action: "remove", Path: through})
			return err
		},
		"unarchive": func() error {
			_, err := runFile(ctx, env, fileArgs{Action: "unarchive", Src: "rel.tar.gz", Dest: filepath.Join(dest, "out", "x")})
			return err
		},
		"archive": func() error {
			_, err := runFile(ctx, env, fileArgs{Action: "archive", Src: "new", Dest: filepath.Join(dest, "out", "a.zip")})
			return err
		},
	}
	for name, run := range steps {
		if err := run(); err == nil {
			t.Errorf("%s wrote through the link", name)
		}
	}
	if b, _ := os.ReadFile(victim); string(b) != "k: original\n" {
		t.Errorf("the file outside dest is now %q", b)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Errorf("outside holds %d entries", len(entries))
	}
	// Removing the link itself is fine.
	if _, err := runFile(ctx, env, fileArgs{Action: "remove", Path: filepath.Join(dest, "out")}); err != nil {
		t.Errorf("removing the link: %v", err)
	}
}
