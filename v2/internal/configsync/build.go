package configsync

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"time"
	"unicode/utf8"
)

// Source is a file the backend side signs.
type Source struct {
	Collector, Name string
	Version         int64
	Content         []byte
}

// BuildOptions are the signing inputs of Build. It is the backend's side of
// the API and is used by jobctl and the tests, never by the agent.
type BuildOptions struct {
	KeyID         string
	Key           ed25519.PrivateKey
	Tenant, Group string
	Counter       int64
	NotAfter      time.Time
	ServerTime    time.Time
}

// Build signs a shared set and the tenant's own files into a response body.
// A shared manifest is included only when there are shared files.
func Build(o BuildOptions, shared, own []Source) (Response, error) {
	if o.Tenant == "" || o.Tenant == SharedTenant || o.Group == "" || len(o.Key) != ed25519.PrivateKeySize {
		return Response{}, errors.New("configsync: tenant, group and key are required")
	}
	var resp Response
	resp.ServerTime = o.ServerTime.UTC().Format(time.RFC3339)
	merged := map[string]Entry{}
	for _, part := range []struct {
		tenant string
		src    []Source
	}{{SharedTenant, shared}, {o.Tenant, own}} {
		if part.tenant == SharedTenant && len(part.src) == 0 {
			continue
		}
		m := Manifest{
			Tenant: part.tenant, Group: o.Group, Counter: o.Counter, Files: []ManifestFile{},
			NotAfter: o.NotAfter.UTC().Format(time.RFC3339), KeyID: o.KeyID,
		}
		src := append([]Source(nil), part.src...)
		sort.Slice(src, func(i, j int) bool {
			return src[i].Collector+"/"+src[i].Name < src[j].Collector+"/"+src[j].Name
		})
		for _, s := range src {
			if !ValidName(s.Name) {
				return resp, fmt.Errorf("configsync: %q is not a valid file name", s.Name)
			}
			f := File{
				Tenant: part.tenant, Collector: s.Collector, Name: s.Name, Version: s.Version,
				SHA256: ContentHash(s.Content), KeyID: o.KeyID,
			}
			if utf8.Valid(s.Content) {
				f.Encoding, f.Content = "utf-8", string(s.Content)
			} else {
				f.Encoding, f.Content = "base64", base64.StdEncoding.EncodeToString(s.Content)
			}
			f, err := SignFile(o.Key, f, o.Group)
			if err != nil {
				return resp, err
			}
			resp.Files = append(resp.Files, f)
			m.Files = append(m.Files, ManifestFile{Collector: s.Collector, Name: s.Name, Version: s.Version, SHA256: f.SHA256})
			merged[s.Collector+"/"+s.Name] = Entry{s.Collector, s.Name, f.SHA256}
		}
		m, err := SignManifest(o.Key, m)
		if err != nil {
			return resp, err
		}
		resp.Manifests = append(resp.Manifests, m)
	}
	entries := make([]Entry, 0, len(merged))
	for _, e := range merged {
		entries = append(entries, e)
	}
	resp.Hash = SetHash(entries)
	return resp, nil
}
