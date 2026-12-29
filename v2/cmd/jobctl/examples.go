package main

import (
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed examples
var exampleFiles embed.FS

func init() { register("examples", "-dir d", examples) }

// examples writes one editable spec per use case and never overwrites a file.
func examples(args []string, stdout io.Writer) error {
	fl := flag.NewFlagSet("examples", flag.ContinueOnError)
	dir := fl.String("dir", "", "where to write the specs")
	if err := parse(fl, args, 0); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("examples needs -dir")
	}
	root, err := fs.Sub(exampleFiles, "examples")
	if err != nil {
		return err
	}
	return fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := filepath.Join(*dir, filepath.FromSlash(name))
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		data, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		if err := writeNew(to, data); err != nil {
			return err
		}
		fmt.Fprintln(stdout, to)
		return nil
	})
}
