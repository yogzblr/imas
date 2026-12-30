package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// writeFileAtomic replaces path with data: write to a temporary file in the same
// directory, flush, rename.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(f.Name(), mode)
	}
	if err != nil {
		return err
	}
	return rename(f.Name(), path)
}

// copyFileAtomic copies src to dst through a temporary file next to dst, so dst
// is always either its old content or the whole new content. It returns the
// SHA-256 of what it wrote.
func copyFileAtomic(src, dst string, mode os.FileMode) (string, error) {
	return copyChecked(src, dst, mode, "")
}

// copyChecked is copyFileAtomic that leaves dst alone unless what it read has
// the SHA-256 want. The bytes hashed are the bytes written, so a file changed
// after it was verified cannot be installed.
func copyChecked(src, dst string, mode os.FileMode, want string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(out.Name())
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(out.Name(), mode)
	}
	if err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if want != "" && sum != want {
		return "", fmt.Errorf("%s is not the file that was verified", filepath.Base(src))
	}
	if err := rename(out.Name(), dst); err != nil {
		return "", err
	}
	return sum, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// rename replaces dst. On Windows a file that a scanner or indexer has open
// briefly refuses to be replaced, so it is retried for a few seconds.
func rename(from, to string) error {
	var err error
	for i := 0; i < 50; i++ {
		if err = os.Rename(from, to); err == nil || runtime.GOOS != "windows" || errors.Is(err, os.ErrNotExist) {
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("replace %s: %w", filepath.Base(to), err)
}
