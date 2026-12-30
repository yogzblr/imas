package configsync

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/yogzblr/imas/v2/internal/canon"
)

// ErrExpired means a validly signed manifest is past its not_after. The agent
// keeps the last good set and reports "stale".
var ErrExpired = errors.New("manifest has expired")

// Verifier holds what a response is checked against.
type Verifier struct {
	Tenant, Group string
	// Keys are the Ed25519 public keys by key id.
	Keys map[string][]byte
	// Installed are the collectors the agent drives.
	Installed []string
	Now       time.Time
	Seen      *State
}

// SetFile is a verified file with its decoded content.
type SetFile struct {
	Tenant, Collector, Name string
	Version                 int64
	SHA256                  string
	Content                 []byte
}

// Set is a verified, merged set: each collector's files in name order.
type Set struct {
	Hash       string
	Files      map[string][]SetFile
	Manifests  []Manifest
	Entries    []Entry
	filesByKey map[string]SetFile // keyed like State.Files, for the seen update
}

func (v Verifier) key(id string) (ed25519.PublicKey, error) {
	k, ok := v.Keys[id]
	if !ok || len(k) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("unknown key %q", id)
	}
	return k, nil
}

func (v Verifier) tenantOK(t string) bool { return t == v.Tenant || t == SharedTenant }

func isHex64(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && s == hex.EncodeToString(b)
}

func manifestFilesHash(m Manifest) (string, error) {
	files := make([]any, 0, len(m.Files))
	for _, f := range m.Files {
		files = append(files, map[string]any{
			"collector": f.Collector, "name": f.Name, "version": f.Version, "sha256": f.SHA256,
		})
	}
	b, err := canon.Marshal(map[string]any{"files": files})
	if err != nil {
		return "", err
	}
	return ContentHash(b), nil
}

// Verify checks a response and returns the merged set. Nothing is trusted
// before its signature has been checked. It does not change v.Seen.
func (v Verifier) Verify(resp Response) (*Set, error) {
	// Always two: the tenant's and the shared one, each signed even when it
	// lists nothing. A response that could leave one out would let a server
	// without the signing key drop a tenant's overrides or the shared files.
	if len(resp.Manifests) != 2 {
		return nil, fmt.Errorf("expected the manifests of the tenant and of %q, got %d manifests", SharedTenant, len(resp.Manifests))
	}
	if len(resp.Files) > MaxFiles {
		return nil, fmt.Errorf("%d files is over the limit of %d", len(resp.Files), MaxFiles)
	}

	// 1. Manifests: tenant, group, signature, shape.
	byTenant := map[string]Manifest{}
	for _, m := range resp.Manifests {
		if !v.tenantOK(m.Tenant) {
			return nil, errors.New("manifest for another tenant")
		}
		if m.Group != v.Group {
			return nil, errors.New("manifest for another group")
		}
		if _, dup := byTenant[m.Tenant]; dup {
			return nil, errors.New("two manifests for one tenant")
		}
		pub, err := v.key(m.KeyID)
		if err != nil {
			return nil, fmt.Errorf("manifest: %w", err)
		}
		msg, err := ManifestSigned(m)
		if err != nil {
			return nil, fmt.Errorf("manifest: %w", err)
		}
		if !ed25519.Verify(pub, msg, m.Signature) {
			return nil, errors.New("manifest: bad signature")
		}
		byTenant[m.Tenant] = m
	}
	for _, tenant := range []string{v.Tenant, SharedTenant} {
		if _, ok := byTenant[tenant]; !ok {
			return nil, fmt.Errorf("no manifest for tenant %q", tenant)
		}
	}
	var notAfter time.Time
	for _, m := range resp.Manifests {
		t, err := time.Parse(time.RFC3339, m.NotAfter)
		if err != nil {
			return nil, errors.New("manifest: not_after is not a time")
		}
		if notAfter.IsZero() || t.Before(notAfter) {
			notAfter = t
		}
		if m.Counter < 0 {
			return nil, errors.New("manifest: negative counter")
		}
		seen := map[string]bool{}
		for _, f := range m.Files {
			if !slices.Contains(v.Installed, f.Collector) {
				return nil, fmt.Errorf("manifest lists a file for collector %q, which is not installed", f.Collector)
			}
			if !ValidName(f.Name) || !isHex64(f.SHA256) || f.Version < 0 {
				return nil, errors.New("manifest: bad file entry")
			}
			k := f.Collector + "/" + f.Name
			if seen[k] {
				return nil, errors.New("manifest: file listed twice")
			}
			seen[k] = true
		}
	}
	if !notAfter.After(v.Now) {
		return nil, ErrExpired
	}

	// 2. Counters never go back, and a counter is not reused for other files.
	for _, m := range resp.Manifests {
		fh, err := manifestFilesHash(m)
		if err != nil {
			return nil, err
		}
		if s, ok := v.Seen.Manifests[manifestKey(m.Tenant, m.Group)]; ok {
			if m.Counter < s.Counter {
				return nil, fmt.Errorf("manifest counter %d is lower than %d already seen", m.Counter, s.Counter)
			}
			if m.Counter == s.Counter && fh != s.FilesHash {
				return nil, errors.New("manifest counter reused for other files")
			}
		}
	}

	// 3. Files: signature, content, version.
	type fkey struct{ tenant, collector, name string }
	files := map[fkey]SetFile{}
	for _, f := range resp.Files {
		if !v.tenantOK(f.Tenant) {
			return nil, errors.New("file for another tenant")
		}
		if !slices.Contains(v.Installed, f.Collector) {
			return nil, fmt.Errorf("file for collector %q, which is not installed", f.Collector)
		}
		if !ValidName(f.Name) {
			return nil, errors.New("file with a bad name")
		}
		pub, err := v.key(f.KeyID)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", f.Collector, f.Name, err)
		}
		msg, err := FileSigned(f, v.Group)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", f.Collector, f.Name, err)
		}
		if !ed25519.Verify(pub, msg, f.Signature) {
			return nil, fmt.Errorf("%s/%s: bad signature", f.Collector, f.Name)
		}
		var content []byte
		switch f.Encoding {
		case "utf-8":
			content = []byte(f.Content)
		case "base64":
			if content, err = base64.StdEncoding.DecodeString(f.Content); err != nil {
				return nil, fmt.Errorf("%s/%s: content is not base64", f.Collector, f.Name)
			}
		default:
			return nil, fmt.Errorf("%s/%s: unknown encoding", f.Collector, f.Name)
		}
		if len(content) > MaxFileBytes {
			return nil, fmt.Errorf("%s/%s: over %d bytes", f.Collector, f.Name, MaxFileBytes)
		}
		if ContentHash(content) != f.SHA256 {
			return nil, fmt.Errorf("%s/%s: content does not match its sha256", f.Collector, f.Name)
		}
		if f.Version < 0 {
			return nil, fmt.Errorf("%s/%s: negative version", f.Collector, f.Name)
		}
		if s, ok := v.Seen.Files[fileKey(f.Tenant, f.Collector, f.Name)]; ok {
			if f.Version < s.Version {
				return nil, fmt.Errorf("%s/%s: version %d is lower than %d already seen", f.Collector, f.Name, f.Version, s.Version)
			}
			if f.Version == s.Version && f.SHA256 != s.SHA256 {
				return nil, fmt.Errorf("%s/%s: version %d reused for other content", f.Collector, f.Name, f.Version)
			}
		}
		k := fkey{f.Tenant, f.Collector, f.Name}
		if _, dup := files[k]; dup {
			return nil, fmt.Errorf("%s/%s: sent twice", f.Collector, f.Name)
		}
		files[k] = SetFile{f.Tenant, f.Collector, f.Name, f.Version, f.SHA256, content}
	}

	// 4. The files received are exactly the manifests' lists.
	claimed := 0
	for tenant, m := range byTenant {
		for _, e := range m.Files {
			f, ok := files[fkey{tenant, e.Collector, e.Name}]
			if !ok {
				return nil, fmt.Errorf("%s/%s is in the manifest but was not sent", e.Collector, e.Name)
			}
			if f.Version != e.Version || f.SHA256 != e.SHA256 {
				return nil, fmt.Errorf("%s/%s does not match the manifest", e.Collector, e.Name)
			}
			claimed++
		}
	}
	if claimed != len(files) {
		return nil, errors.New("files were sent that no manifest lists")
	}

	// 5. Merge: a tenant file replaces a shared one of the same name.
	merged := map[string]SetFile{}
	for _, tenant := range []string{SharedTenant, v.Tenant} {
		for k, f := range files {
			if k.tenant == tenant {
				merged[k.collector+"/"+k.name] = f
			}
		}
	}
	set := &Set{Files: map[string][]SetFile{}, filesByKey: map[string]SetFile{}}
	for _, m := range resp.Manifests {
		set.Manifests = append(set.Manifests, m)
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f := merged[k]
		set.Files[f.Collector] = append(set.Files[f.Collector], f)
		set.Entries = append(set.Entries, Entry{f.Collector, f.Name, f.SHA256})
	}
	for k, f := range files {
		set.filesByKey[fileKey(k.tenant, k.collector, k.name)] = f
	}
	set.Hash = SetHash(set.Entries)
	if resp.Hash != set.Hash {
		return nil, errors.New("the set hash does not match the files")
	}
	return set, nil
}

// remember records what a verified set raised the highest seen values to.
func (s *State) remember(set *Set) error {
	for _, m := range set.Manifests {
		fh, err := manifestFilesHash(m)
		if err != nil {
			return err
		}
		k := manifestKey(m.Tenant, m.Group)
		if cur, ok := s.Manifests[k]; !ok || m.Counter >= cur.Counter {
			s.Manifests[k] = SeenManifest{Counter: m.Counter, FilesHash: fh}
		}
	}
	for k, f := range set.filesByKey {
		if cur, ok := s.Files[k]; !ok || f.Version >= cur.Version {
			s.Files[k] = SeenFile{Version: f.Version, SHA256: f.SHA256}
		}
	}
	return nil
}
