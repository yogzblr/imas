package safearc

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// maxHops bounds the links followed while resolving one path.
const maxHops = 40

// Resolve is where the absolute path p really leads: every symbolic link on
// the way is followed as it is on disk now, and ".." is applied to the real
// directory reached, not to the text before it. p must not be cleaned first if
// its ".." are to be read that way. The part of p that does not exist yet is
// taken as written.
func Resolve(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("path is not absolute")
	}
	sep := string(filepath.Separator)
	split := func(s string) []string { return strings.Split(filepath.ToSlash(s), "/") }
	vol := filepath.VolumeName(p)
	cur, rest := vol+sep, split(p[len(vol):])
	for hops := 0; len(rest) > 0; {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				cur = next
				continue
			}
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if hops++; hops > maxHops {
			return "", errors.New("too many links")
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if v := filepath.VolumeName(target); v != "" || filepath.IsAbs(target) {
			if v == "" {
				v = filepath.VolumeName(cur)
			}
			cur = v + sep
			target = target[len(filepath.VolumeName(target)):]
		} else if strings.HasPrefix(filepath.ToSlash(target), "/") {
			cur = filepath.VolumeName(cur) + sep
		}
		rest = append(split(target), rest...)
	}
	return cur, nil
}

// Within reports whether the clean path p is dir or below it. It compares
// names as the platform's file systems usually do: without case on Windows.
func Within(dir, p string) bool {
	if runtime.GOOS == "windows" {
		dir, p = strings.ToLower(dir), strings.ToLower(p)
	}
	if p == dir {
		return true
	}
	if !strings.HasSuffix(dir, string(filepath.Separator)) {
		dir += string(filepath.Separator)
	}
	return strings.HasPrefix(p, dir)
}

// CheckLinks refuses a directory that holds a link leading out of it, followed
// on disk as it is.
func CheckLinks(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	real, err := Resolve(abs)
	if err != nil {
		return err
	}
	out, err := escapingLinks(real)
	if err != nil {
		return err
	}
	for p := range out {
		rel, _ := filepath.Rel(real, p)
		return unsafef("link %q leads out of the directory", filepath.ToSlash(rel))
	}
	return nil
}

// escapingLinks lists the links under dir (a resolved path) that lead out of
// it, or that cannot be resolved.
func escapingLinks(dir string) (map[string]bool, error) {
	out := map[string]bool{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		if real, err := Resolve(p); err != nil || !Within(dir, real) {
			out[p] = true
		}
		return nil
	})
	return out, err
}
