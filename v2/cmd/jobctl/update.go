package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/yogzblr/imas/v2/internal/updater"
)

func init() {
	register("update", "-version v (-binary f [-repo dir] | -sha256 hex) [-min-version v] [-ring r] [-os o] [-arch a] [-fault f] [-out update.json]", update)
}

// updateFaults are the bad updates tests need. The updater must change nothing
// for any of them.
var updateFaults = []string{"bad-signature", "bad-hash", "unknown-key", "wrong-ring", "wrong-tenant"}

// update writes an update.v1 record: a release manifest signed with the release
// key (not the job key) and sealed to the updater. The manifest carries no URL.
func update(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	keys := fs.String("backend", "backend.json", "backend keys")
	ver := fs.String("version", "", "version of the new agent")
	minVer := fs.String("min-version", "", "oldest installed version this update may replace")
	ring := fs.String("ring", "test", "release ring")
	goos := fs.String("os", runtime.GOOS, "target operating system")
	goarch := fs.String("arch", runtime.GOARCH, "target architecture")
	binary := fs.String("binary", "", "the agent binary: its SHA-256 goes into the manifest")
	repo := fs.String("repo", "", "folder repository: the binary is copied into it where the updater looks")
	sha := fs.String("sha256", "", "SHA-256 of the binary, instead of -binary")
	fault := fs.String("fault", "", "write a bad update: "+strings.Join(updateFaults, ", "))
	out := fs.String("out", "update.json", "file to write")
	if err := parse(fs, args, 0); err != nil {
		return err
	}
	if *ver == "" {
		return errors.New("-version is required")
	}
	if (*binary == "") == (*sha == "") {
		return errors.New("give exactly one of -binary and -sha256")
	}
	if *repo != "" && *binary == "" {
		return errors.New("-repo needs -binary")
	}
	if *fault != "" && !contains(updateFaults, *fault) {
		return fmt.Errorf("unknown fault %q: use one of %s", *fault, strings.Join(updateFaults, ", "))
	}
	b, err := loadBackend(*keys)
	if err != nil {
		return err
	}
	c := updater.Component{
		Component: updater.ComponentAgent, Version: *ver, MinVersion: *minVer,
		OS: *goos, Arch: *goarch, SHA256: *sha,
	}
	if *binary != "" {
		if c.SHA256, err = fileDigest(*binary); err != nil {
			return err
		}
	}
	if *repo != "" {
		dst := filepath.Join(append([]string{*repo}, updater.RepoPath(c)...)...)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := copyFile(*binary, dst); err != nil {
			return err
		}
	}
	m := updater.Manifest{
		Tenant: b.Tenant, Group: b.Group, Ring: *ring, Components: []updater.Component{c},
		KeyID: releaseKeyID, Version: updater.FormatVersion,
	}
	switch *fault {
	case "bad-hash":
		// The record is right about a binary that is not the one in the
		// repository.
		flip := []byte(m.Components[0].SHA256)
		if flip[0] == '0' {
			flip[0] = '1'
		} else {
			flip[0] = '0'
		}
		m.Components[0].SHA256 = string(flip)
	case "unknown-key":
		m.KeyID = "release-unknown"
	case "wrong-ring":
		m.Ring = *ring + "-other"
	case "wrong-tenant":
		m.Tenant = b.Tenant + "-other"
	}
	key := ed25519.NewKeyFromSeed(b.ReleaseSeed)
	var rec []byte
	if *fault == "bad-signature" {
		m.Signature = make([]byte, ed25519.SignatureSize)
		rec, err = updater.Seal(m, updaterEncKeyID, b.UpdaterEncPub)
	} else {
		rec, err = updater.Sign(m, key, updaterEncKeyID, b.UpdaterEncPub)
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, rec, 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s  %s\n", c.SHA256, *out)
	return err
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func fileDigest(path string) (string, error) {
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

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}
