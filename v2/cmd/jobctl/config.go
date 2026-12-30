package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/yogzblr/imas/v2/internal/configsync"
)

func init() {
	register("config", "-dir <files> [-shared-dir d] [-counter n] [-version n] [-valid 24h] [-fault f] [-backend b.json] [-out set.json]", configCmd)
}

// configFaults are the bad sets tests need. The agent must apply none of them.
var configFaults = []string{"bad-signature", "missing-file", "extra-file", "old-counter", "unknown-key", "wrong-group", "wrong-tenant", "expired"}

// readSources reads <dir>/<collector>/<name> files.
func readSources(dir string, version int64) ([]configsync.Source, error) {
	var out []configsync.Source
	for _, c := range configsync.CollectorNames {
		entries, err := os.ReadDir(filepath.Join(dir, c))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() || !e.Type().IsRegular() {
				return nil, fmt.Errorf("%s/%s: not a regular file", c, e.Name())
			}
			data, err := os.ReadFile(filepath.Join(dir, c, e.Name()))
			if err != nil {
				return nil, err
			}
			out = append(out, configsync.Source{Collector: c, Name: e.Name(), Version: version, Content: data})
		}
	}
	// Anything else at the top is a mistake worth saying so about.
	top, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range top {
		if !slices.Contains(configsync.CollectorNames, e.Name()) {
			return nil, fmt.Errorf("%s: only the folders %s are read", e.Name(), strings.Join(configsync.CollectorNames, ", "))
		}
	}
	return out, nil
}

func configCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	dir := fs.String("dir", "", "the tenant's files, as <collector>/<name>")
	shared := fs.String("shared-dir", "", "shared files, laid out the same way (optional)")
	counter := fs.Int64("counter", 1, "manifest counter")
	version := fs.Int64("version", 1, "version of every file")
	valid := fs.Duration("valid", 24*time.Hour, "how long the manifest stays valid")
	fault := fs.String("fault", "", "write a bad set: "+strings.Join(configFaults, ", "))
	out := fs.String("out", "set.json", "file to write: the body of a 200 response")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("config: -dir is required")
	}
	if *fault != "" && !slices.Contains(configFaults, *fault) {
		return fmt.Errorf("config: unknown fault %q", *fault)
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	own, err := readSources(*dir, *version)
	if err != nil {
		return err
	}
	var sh []configsync.Source
	if *shared != "" {
		if sh, err = readSources(*shared, *version); err != nil {
			return err
		}
	}
	o := configsync.BuildOptions{
		KeyID: configKeyID, Key: ed25519.NewKeyFromSeed(b.ConfigSeed), Tenant: b.Tenant, Group: b.Group,
		Counter: *counter, NotAfter: time.Now().Add(*valid), ServerTime: time.Now(),
	}
	switch *fault {
	case "old-counter":
		o.Counter = max(*counter-1, 0)
	case "unknown-key":
		o.KeyID = "no-such-key"
	case "wrong-group":
		o.Group = b.Group + "-other"
	case "wrong-tenant":
		o.Tenant = b.Tenant + "-other"
	case "expired":
		o.NotAfter = time.Now().Add(-time.Hour)
	}
	resp, err := configsync.Build(o, sh, own)
	if err != nil {
		return err
	}
	switch *fault {
	case "bad-signature":
		if len(resp.Files) == 0 {
			return errors.New("config: bad-signature needs at least one file")
		}
		resp.Files[0].Signature[0] ^= 1
	case "missing-file":
		if len(resp.Files) == 0 {
			return errors.New("config: missing-file needs at least one file")
		}
		resp.Files = resp.Files[1:]
	case "extra-file":
		f, err := configsync.SignFile(o.Key, configsync.File{
			Tenant: o.Tenant, Collector: "alloy", Name: "999-extra.alloy", Encoding: "utf-8", Content: "// extra\n",
			SHA256: configsync.ContentHash([]byte("// extra\n")), Version: 1, KeyID: o.KeyID,
		}, o.Group)
		if err != nil {
			return err
		}
		resp.Files = append(resp.Files, f)
	}
	data, err := json.MarshalIndent(resp, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(data, '\n'), 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote %s: %d files, counter %d, hash %s\n", *out, len(resp.Files), o.Counter, resp.Hash)
	return nil
}
