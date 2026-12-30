package localact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/appdeploy/safearc"
)

type fileArgs struct {
	Action string   `json:"action"`
	Path   string   `json:"path,omitempty"`
	Paths  []string `json:"paths,omitempty"`
	Mode   any      `json:"mode,omitempty"`
	Src    string   `json:"src,omitempty"`
	Dest   string   `json:"dest,omitempty"`
	Format string   `json:"format,omitempty"`
}

func init() { register("file", []string{"action"}, runFile) }

// parseMode takes "0755" (octal text) or a number already holding the mode,
// as YAML gives for 0755. A number that cannot be a mode is refused: 755 in
// decimal would be a different mode from the one meant.
func parseMode(v any, def os.FileMode) (os.FileMode, error) {
	switch x := v.(type) {
	case nil:
		return def, nil
	case string:
		s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(x), "0o"), "0O")
		m, err := strconv.ParseUint(s, 8, 32)
		if err != nil || m > 0o777 {
			return 0, errors.New("mode must be octal text such as \"0755\" (setuid, setgid and sticky are not supported)")
		}
		return os.FileMode(m), nil
	case int:
		return modeNumber(int64(x))
	case int64:
		return modeNumber(x)
	case float64:
		if x == float64(int64(x)) {
			return modeNumber(int64(x))
		}
	}
	return 0, errors.New("mode must be octal text such as \"0755\"")
}

func modeNumber(n int64) (os.FileMode, error) {
	if n < 0 || n > 0o777 {
		return 0, errors.New("mode must be octal text such as \"0755\" (a number above 0777 is taken for decimal)")
	}
	return os.FileMode(n), nil
}

func runFile(ctx context.Context, env registry.Env, a fileArgs) (registry.Output, error) {
	fail := func(err error) (registry.Output, error) {
		return registry.Output{}, fmt.Errorf("file: %s: %w", a.Action, err)
	}
	var err error
	switch a.Action {
	case "mkdir":
		err = fileMkdir(env, a)
	case "unarchive":
		err = fileUnarchive(env, a)
	case "archive":
		err = fileArchive(env, a)
	case "copy":
		err = fileCopy(ctx, env, a)
	case "remove":
		err = fileRemove(env, a)
	case "chmod":
		err = fileChmod(env, a)
	default:
		err = fmt.Errorf("unknown action %q", a.Action)
	}
	if err != nil {
		return fail(err)
	}
	return registry.Output{}, nil
}

func fileMkdir(env registry.Env, a fileArgs) error {
	p, err := writeTo(env, a.Path)
	if err != nil {
		return err
	}
	mode, err := parseMode(a.Mode, 0o755)
	if err != nil {
		return err
	}
	return os.MkdirAll(p, mode.Perm())
}

func fileChmod(env registry.Env, a fileArgs) error {
	if isWindows() {
		return errors.New("chmod is not supported on Windows")
	}
	p, err := writeTo(env, a.Path)
	if err != nil {
		return err
	}
	if a.Mode == nil {
		return errors.New("mode is required")
	}
	mode, err := parseMode(a.Mode, 0)
	if err != nil {
		return err
	}
	return os.Chmod(p, mode)
}

func fileRemove(env registry.Env, a fileArgs) error {
	paths := slices.Clone(a.Paths)
	if a.Path != "" {
		paths = append(paths, a.Path)
	}
	if len(paths) == 0 {
		return errors.New("path or paths is required")
	}
	resolved := make([]string, len(paths))
	for i, raw := range paths {
		p, err := abs(env, raw)
		if err != nil {
			return err
		}
		// Never remove a filesystem root, the bundle, or a path that is not
		// below one.
		if filepath.Dir(p) == p || p == filepath.Clean(env.ManifestDir) {
			return errors.New("refusing to remove a root or the bundle directory")
		}
		// Removing a link removes the link itself, so only the way to it
		// is checked.
		if err := env.Trees.Check(filepath.Dir(p)); err != nil {
			return err
		}
		resolved[i] = p
	}
	for _, p := range resolved {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}

func archiveFormat(explicit, name string) (string, error) {
	f := explicit
	if f == "" {
		switch lower := strings.ToLower(name); {
		case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
			f = safearc.TarGz
		case strings.HasSuffix(lower, ".tar.bz2"), strings.HasSuffix(lower, ".tbz2"):
			f = safearc.TarBz2
		case strings.HasSuffix(lower, ".zip"):
			f = safearc.Zip
		}
	}
	switch f {
	case safearc.TarGz, safearc.TarBz2, safearc.Zip:
		return f, nil
	case "":
		return "", errors.New("format is required: zip, tar.gz or tar.bz2")
	}
	return "", fmt.Errorf("unknown format %q", f)
}

const maxArchiveFile = 2 << 30

func fileUnarchive(env registry.Env, a fileArgs) error {
	format, err := archiveFormat(a.Format, a.Src)
	if err != nil {
		return err
	}
	dest, err := writeTo(env, a.Dest)
	if err != nil {
		return err
	}
	data, err := readFileFrom(env, a.Src)
	if err != nil {
		return err
	}
	if len(data) > maxArchiveFile {
		return errors.New("archive is too large")
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	env.Trees.Add(dest)
	// Links that stay inside the destination are allowed, since release
	// archives hold them; hard links and anything that leaves are not.
	return safearc.Extract(data, format, dest, safearc.Options{InternalSymlinks: true})
}

func fileArchive(env registry.Env, a fileArgs) error {
	format, err := archiveFormat(a.Format, a.Dest)
	if err != nil {
		return err
	}
	if format == safearc.TarBz2 {
		return errors.New("archive supports zip and tar.gz")
	}
	src, err := abs(env, a.Src)
	if err != nil {
		return err
	}
	dest, err := writeTo(env, a.Dest)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	switch format {
	case safearc.Zip:
		err = writeZip(&buf, src)
	default:
		err = writeTarGz(&buf, src)
	}
	if err != nil {
		return err
	}
	return writeFileAtomic(env, dest, buf.Bytes(), 0o644)
}

// walkFiles lists the regular files and directories under src, refusing links
// and special files rather than following them.
func walkFiles(src string, fn func(rel string, info fs.FileInfo, full string) error) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return errors.New("src is not a regular file or directory")
		}
		return fn(filepath.Base(src), info, src)
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file or directory", filepath.ToSlash(rel))
		}
		return fn(filepath.ToSlash(rel), info, p)
	})
}

func writeTarGz(w io.Writer, src string) error {
	zw := gzip.NewWriter(w)
	tw := tar.NewWriter(zw)
	err := walkFiles(src, func(rel string, info fs.FileInfo, full string) error {
		h, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		h.Name = rel
		h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
		if info.IsDir() {
			h.Name += "/"
		}
		if err := tw.WriteHeader(h); err != nil || info.IsDir() {
			return err
		}
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	return errors.Join(err, tw.Close(), zw.Close())
}

func writeZip(w io.Writer, src string) error {
	zw := zip.NewWriter(w)
	err := walkFiles(src, func(rel string, info fs.FileInfo, full string) error {
		h, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		h.Name = rel
		if info.IsDir() {
			h.Name += "/"
			_, err = zw.CreateHeader(h)
			return err
		}
		h.Method = zip.Deflate
		out, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(out, f)
		return err
	})
	return errors.Join(err, zw.Close())
}

func fileCopy(ctx context.Context, env registry.Env, a fileArgs) error {
	dest, err := writeTo(env, a.Dest)
	if err != nil {
		return err
	}
	if a.Src == "" {
		return errors.New("src is required")
	}
	// A relative src is read through the bundle's root, so it cannot leave.
	if !filepath.IsAbs(a.Src) {
		return copyFromBundle(env, a.Src, dest)
	}
	src := filepath.Clean(a.Src)
	return walkFiles(src, func(rel string, info fs.FileInfo, full string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		target := dest
		if info2, err := os.Lstat(src); err == nil && info2.IsDir() {
			target = filepath.Join(dest, filepath.FromSlash(rel))
		}
		if info.IsDir() {
			return mkdirAll(env, target, 0o755)
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return err
		}
		return writeFileAtomic(env, target, data, info.Mode().Perm())
	})
}

func copyFromBundle(env registry.Env, rel, dest string) error {
	root, err := os.OpenRoot(env.ManifestDir)
	if err != nil {
		return err
	}
	defer root.Close()
	rel = filepath.ToSlash(filepath.Clean(rel))
	info, err := root.Stat(rel)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		data, err := root.ReadFile(rel)
		if err != nil {
			return err
		}
		return writeFileAtomic(env, dest, data, info.Mode().Perm())
	}
	sub, err := root.OpenRoot(rel)
	if err != nil {
		return err
	}
	defer sub.Close()
	return fs.WalkDir(sub.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dest, filepath.FromSlash(p))
		if d.IsDir() {
			return mkdirAll(env, target, 0o755)
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		data, err := sub.ReadFile(p)
		if err != nil {
			return err
		}
		return writeFileAtomic(env, target, data, fi.Mode().Perm())
	})
}
