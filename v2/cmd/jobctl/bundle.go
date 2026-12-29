package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

func init() { register("bundle", "[-out bundle.tar.gz] <dir>", bundle) }

func bundle(args []string, stdout io.Writer) error {
	fl := flag.NewFlagSet("bundle", flag.ContinueOnError)
	out := fl.String("out", "bundle.tar.gz", "file to write")
	if err := parse(fl, args, 1); err != nil {
		return err
	}
	data, sha, err := buildBundle(fl.Arg(0))
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s  %s\n", sha, *out)
	return err
}

// buildBundle packs a directory into a tar.gz that depends only on its names,
// contents and executable bits. Links and special files are refused.
func buildBundle(dir string) ([]byte, string, error) {
	if info, err := os.Stat(filepath.Join(dir, "manifest.yaml")); err != nil || !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("%s has no manifest.yaml", dir)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	root := os.DirFS(dir)
	err := fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		h := &tar.Header{Name: name, Mode: 0o644, Format: tar.FormatPAX}
		switch {
		case d.IsDir():
			h.Typeflag, h.Name, h.Mode = tar.TypeDir, name+"/", 0o755
			return tw.WriteHeader(h)
		case !info.Mode().IsRegular():
			return fmt.Errorf("%s is not a regular file", name)
		}
		data, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o111 != 0 {
			h.Mode = 0o755
		}
		h.Typeflag, h.Size = tar.TypeReg, int64(len(data))
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err := errors.Join(err, tw.Close(), zw.Close()); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:]), nil
}
