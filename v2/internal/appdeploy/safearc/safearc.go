// Package safearc unpacks tar.gz, tar.bz2 and zip archives into a directory
// without letting any entry reach outside it. It is used for the bundle itself
// (strict: no links at all) and for the "unarchive" file action.
package safearc

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// Formats.
const (
	TarGz  = "tar.gz"
	TarBz2 = "tar.bz2"
	Zip    = "zip"
)

// Limits bound what an archive may create. Zero fields take the defaults.
type Limits struct {
	MaxFiles int
	// MaxBytes is the total of the unpacked file sizes.
	MaxBytes int64
}

const (
	defaultMaxFiles = 100_000
	defaultMaxBytes = 1 << 30
)

// Options for Extract.
type Options struct {
	Limits
	// InternalSymlinks lets an archive hold symbolic links whose targets stay
	// inside the destination. Hard links, devices and other special entries are
	// always refused. A bundle sets this to false.
	InternalSymlinks bool
}

// ErrUnsafe wraps every refusal caused by an entry's name, type or size.
var ErrUnsafe = errors.New("unsafe archive entry")

func unsafef(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsafe, fmt.Sprintf(format, a...))
}

// cleanName turns an entry name into a relative slash path, or refuses it.
func cleanName(name string) (string, error) {
	if name == "" {
		return "", unsafef("empty name")
	}
	if strings.ContainsAny(name, "\\\x00") || strings.HasPrefix(name, "/") || (len(name) >= 2 && name[1] == ':') {
		return "", unsafef("absolute or non-portable name %q", name)
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", unsafef("name %q leaves the directory", name)
		}
		if runtime.GOOS == "windows" && badWindowsName(part) {
			return "", unsafef("name %q is not a file name on Windows", name)
		}
	}
	c := path.Clean(name)
	if c == "." {
		return ".", nil
	}
	return c, nil
}

// Extract unpacks data into dest, which must exist.
func Extract(data []byte, format, dest string, opt Options) error {
	if opt.MaxFiles == 0 {
		opt.MaxFiles = defaultMaxFiles
	}
	if opt.MaxBytes == 0 {
		opt.MaxBytes = defaultMaxBytes
	}
	abs, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	real, err := Resolve(abs)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	x := &extractor{root: root, opt: opt, dest: real}
	err = x.extract(data, format)
	// A link is checked when it is made, but a later entry can change where it
	// leads, so all are checked again once everything is on disk.
	if err == nil {
		err = x.verifyLinks()
	}
	if err != nil {
		x.removeLinks()
	}
	return err
}

func (x *extractor) extract(data []byte, format string) error {
	switch format {
	case TarGz:
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return fmt.Errorf("not a gzip archive")
		}
		defer zr.Close()
		return x.tar(zr)
	case TarBz2:
		return x.tar(bzip2.NewReader(bytes.NewReader(data)))
	case Zip:
		return x.zip(data)
	}
	return fmt.Errorf("unknown archive format %q", format)
}

type extractor struct {
	root *os.Root
	// dest is where the destination really is.
	dest string
	// links are the names of the links made; before holds the links that led
	// out of dest before the first of them, which are not this archive's.
	links  []string
	before map[string]bool
	opt    Options
	files  int
	bytes  int64
	seen   map[string]bool
	// dirs are the directories already counted.
	dirs map[string]bool
}

// count adds one entry. The directories its name implies count too: each is
// an inode the archive creates.
func (x *extractor) count(name string, isDir bool) error {
	if x.seen == nil {
		x.seen, x.dirs = map[string]bool{}, map[string]bool{}
	}
	// Names that differ only in case collide on some systems.
	key := strings.ToLower(name)
	if x.seen[key] {
		return unsafef("entry %q appears twice", name)
	}
	x.seen[key] = true
	if !isDir || !x.dirs[key] {
		x.files++
	}
	if isDir {
		x.dirs[key] = true
	}
	for d := path.Dir(key); d != "." && !x.dirs[d] && x.files <= x.opt.MaxFiles; d = path.Dir(d) {
		x.dirs[d] = true
		x.files++
	}
	if x.files > x.opt.MaxFiles {
		return unsafef("more than %d entries", x.opt.MaxFiles)
	}
	return nil
}

func (x *extractor) tar(r io.Reader) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("unreadable archive")
		}
		name, err := cleanName(h.Name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if name == "." {
				continue
			}
			if err := x.count(name, true); err != nil {
				return err
			}
			if err := x.root.MkdirAll(name, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if name == "." {
				return unsafef("file named %q", h.Name)
			}
			if err := x.count(name, false); err != nil {
				return err
			}
			if err := x.file(name, fs.FileMode(h.Mode)&0o111 != 0, tr, h.Size); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if !x.opt.InternalSymlinks {
				return unsafef("link %q", h.Name)
			}
			if err := x.count(name, false); err != nil {
				return err
			}
			if err := x.symlink(name, h.Linkname); err != nil {
				return err
			}
		case tar.TypeXGlobalHeader:
		default:
			return unsafef("entry %q is not a file or directory", h.Name)
		}
	}
}

func (x *extractor) zip(data []byte) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("unreadable archive")
	}
	for _, f := range zr.File {
		name, err := cleanName(f.Name)
		if err != nil {
			return err
		}
		mode := f.Mode()
		switch {
		case f.FileInfo().IsDir():
			if name == "." {
				continue
			}
			if err := x.count(name, true); err != nil {
				return err
			}
			if err := x.root.MkdirAll(name, 0o755); err != nil {
				return err
			}
		case mode&fs.ModeSymlink != 0:
			if !x.opt.InternalSymlinks {
				return unsafef("link %q", f.Name)
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			target, err := io.ReadAll(io.LimitReader(rc, 4097))
			rc.Close()
			if err != nil || len(target) > 4096 {
				return unsafef("link %q", f.Name)
			}
			if err := x.count(name, false); err != nil {
				return err
			}
			if err := x.symlink(name, string(target)); err != nil {
				return err
			}
		case mode.IsRegular():
			if name == "." {
				return unsafef("file named %q", f.Name)
			}
			if err := x.count(name, false); err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			err = x.file(name, mode&0o111 != 0, rc, int64(f.UncompressedSize64))
			rc.Close()
			if err != nil {
				return err
			}
		default:
			return unsafef("entry %q is not a file or directory", f.Name)
		}
	}
	return nil
}

// file writes one regular file. The declared size is only a hint: what is
// copied is counted.
func (x *extractor) file(name string, exec bool, r io.Reader, declared int64) error {
	if declared > x.opt.MaxBytes-x.bytes {
		return unsafef("archive is larger than %d bytes", x.opt.MaxBytes)
	}
	if dir := path.Dir(name); dir != "." {
		if err := x.root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	mode := fs.FileMode(0o644)
	if exec {
		mode = 0o755
	}
	f, err := x.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, x.opt.MaxBytes-x.bytes+1))
	x.bytes += n
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if x.bytes > x.opt.MaxBytes {
		return unsafef("archive is larger than %d bytes", x.opt.MaxBytes)
	}
	if exec {
		_ = x.root.Chmod(name, 0o755) // the umask may have cut it
	}
	return nil
}

// symlink creates a link only if its target stays inside the destination, both
// as written and as the disk resolves it: with "a" a link to ".", the target
// "a/.." reads as "." but leads to the destination's parent.
func (x *extractor) symlink(name, target string) error {
	if target == "" || strings.ContainsAny(target, "\\\x00") || strings.HasPrefix(target, "/") || (len(target) >= 2 && target[1] == ':') {
		return unsafef("link %q has an absolute or odd target", name)
	}
	resolved := path.Join(path.Dir(name), target)
	if resolved == ".." || strings.HasPrefix(resolved, "../") {
		return unsafef("link %q leaves the directory", name)
	}
	if dir := path.Dir(name); dir != "." {
		if err := x.root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if x.before == nil {
		before, err := escapingLinks(x.dest)
		if err != nil {
			return err
		}
		x.before = before
	}
	parent, err := Resolve(filepath.Join(x.dest, filepath.FromSlash(path.Dir(name))))
	if err != nil {
		return unsafef("link %q: %v", name, err)
	}
	// Not filepath.Join, which would remove ".." before the links are followed.
	real, err := Resolve(parent + string(filepath.Separator) + filepath.FromSlash(target))
	if err != nil || !Within(x.dest, real) {
		return unsafef("link %q leaves the directory", name)
	}
	if err := x.root.Symlink(filepath.FromSlash(target), name); err != nil {
		return err
	}
	x.links = append(x.links, name)
	return nil
}

// verifyLinks refuses the archive if, with it unpacked, any link under the
// destination leads out of it that did not do so before.
func (x *extractor) verifyLinks() error {
	if len(x.links) == 0 {
		return nil
	}
	now, err := escapingLinks(x.dest)
	if err != nil {
		return err
	}
	for p := range now {
		if !x.before[p] {
			rel, _ := filepath.Rel(x.dest, p)
			return unsafef("link %q leaves the directory", filepath.ToSlash(rel))
		}
	}
	return nil
}

// removeLinks takes back the links made, newest first, after a refusal.
func (x *extractor) removeLinks() {
	for i := len(x.links) - 1; i >= 0; i-- {
		_ = x.root.Remove(x.links[i])
	}
}

// CheckTree refuses a directory that holds anything but regular files and
// directories. A bundle fetched from git goes through it.
func CheckTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			rel, _ := filepath.Rel(dir, p)
			return unsafef("%q is not a file or directory", filepath.ToSlash(rel))
		}
		return nil
	})
}
