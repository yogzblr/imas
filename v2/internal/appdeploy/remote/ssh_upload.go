package remote

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
)

// uploadSource resolves the local side of an upload. It must lie inside the
// bundle or the job's work directory: a workflow does not get to send any
// other file of the agent's host.
func uploadSource(env registry.Env, src string) (string, error) {
	if src == "" {
		return "", errors.New("upload: src is empty")
	}
	p := rel(env.ManifestDir, src)
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", errors.New("upload: src cannot be read")
	}
	for _, root := range []string{env.ManifestDir, env.WorkDir} {
		if root == "" {
			continue
		}
		r, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		if rl, err := filepath.Rel(r, real); err == nil && rl != ".." && !strings.HasPrefix(rl, ".."+string(filepath.Separator)) {
			return real, nil
		}
	}
	return "", errors.New("upload: src is outside the bundle and the work directory")
}

// upload copies a file or a directory tree to dest over SFTP. A file goes to
// dest, or into dest when that ends in "/" or is a directory; a directory's
// contents go into dest. Symbolic links and special files are refused.
func upload(client *ssh.Client, src, dest, mode string) error {
	if dest == "" {
		return errors.New("upload: dest is empty")
	}
	var perm fs.FileMode
	if mode != "" {
		m, err := strconv.ParseUint(mode, 8, 32)
		if err != nil || m > 0o7777 {
			return errors.New("upload: mode is not an octal number")
		}
		perm = fs.FileMode(m)
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		return errors.New("upload: the server has no SFTP")
	}
	defer sc.Close()

	info, err := os.Lstat(src)
	if err != nil {
		return errors.New("upload: src cannot be read")
	}
	if !info.IsDir() {
		target := dest
		if st, err := sc.Stat(dest); strings.HasSuffix(dest, "/") || (err == nil && st.IsDir()) {
			target = path.Join(dest, filepath.Base(src))
		}
		return putFile(sc, src, target, info, perm)
	}
	if err := sc.MkdirAll(dest); err != nil {
		return fmt.Errorf("upload: cannot create %s", dest)
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.New("upload: a file cannot be read")
		}
		r, _ := filepath.Rel(src, p)
		if r == "." {
			return nil
		}
		target := path.Join(dest, filepath.ToSlash(r))
		fi, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return sc.MkdirAll(target)
		case fi.Mode().IsRegular():
			return putFile(sc, p, target, fi, perm)
		}
		return fmt.Errorf("upload: %s is a link or a special file", filepath.ToSlash(r))
	})
}

func putFile(sc *sftp.Client, local, remote string, info fs.FileInfo, perm fs.FileMode) error {
	if !info.Mode().IsRegular() {
		return errors.New("upload: src is a link or a special file")
	}
	if dir := path.Dir(remote); dir != "." && dir != "/" {
		if err := sc.MkdirAll(dir); err != nil {
			return fmt.Errorf("upload: cannot create %s", dir)
		}
	}
	in, err := os.Open(local)
	if err != nil {
		return errors.New("upload: src cannot be read")
	}
	defer in.Close()
	out, err := sc.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("upload: cannot write %s", remote)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("upload: writing %s failed", remote)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("upload: writing %s failed", remote)
	}
	if perm == 0 {
		perm = info.Mode().Perm()
	}
	if err := sc.Chmod(remote, perm); err != nil {
		return fmt.Errorf("upload: cannot set the mode of %s", remote)
	}
	return nil
}
