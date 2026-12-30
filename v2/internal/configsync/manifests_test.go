package configsync

import (
	"context"
	"maps"
	"strings"
	"testing"
)

// keepOnly is what a server without the signing key can do to a response: drop
// every manifest but one tenant's, with its files, and recompute the hash,
// which is not signed.
func keepOnly(full Response, tenant string) Response {
	cut := Response{ServerTime: full.ServerTime}
	var entries []Entry
	for _, m := range full.Manifests {
		if m.Tenant == tenant {
			cut.Manifests = append(cut.Manifests, m)
			for _, f := range m.Files {
				entries = append(entries, Entry{f.Collector, f.Name, f.SHA256})
			}
		}
	}
	for _, f := range full.Files {
		if f.Tenant == tenant {
			cut.Files = append(cut.Files, f)
		}
	}
	cut.Hash = SetHash(entries)
	return cut
}

func TestResponseMissingAManifestIsRefused(t *testing.T) {
	shared := []Source{src("fluent-bit", "010-base.conf", "shared baseline\n", 1), src("fluent-bit", "020-out.conf", "shared default\n", 1)}
	own := []Source{src("fluent-bit", "020-out.conf", "tenant override\n", 1)}
	for name, sets := range map[string]struct{ shared, own []Source }{
		"both have files": {shared, own},
		"no tenant files": {shared, nil},
		"no shared files": {nil, own},
		"both empty":      {nil, nil},
	} {
		for _, keep := range []string{SharedTenant, "acme"} {
			t.Run(name+", keep "+keep, func(t *testing.T) {
				f := newFixture(t)
				full := f.build(t, sets.shared, sets.own)
				if len(full.Manifests) != 2 {
					t.Fatalf("a full response has %d manifests, want 2", len(full.Manifests))
				}
				if _, err := f.verifier(newState()).Verify(full); err != nil {
					t.Fatalf("full response refused: %v", err)
				}
				mustFail(t, f.verifier(newState()), keepOnly(full, keep), "manifest")
			})
		}
	}
}

// What the review saw on disk: the tenant's override replaced by the shared
// file, or the shared baseline deleted.
func TestOmittedManifestLeavesTheDirectory(t *testing.T) {
	for _, keep := range []string{SharedTenant, "acme"} {
		t.Run("keep "+keep, func(t *testing.T) {
			e := newEnv(t)
			full := e.set(1,
				[]Source{src("fluent-bit", "010-base.conf", "shared baseline\n", 1), src("fluent-bit", "020-out.conf", "shared default\n", 1)},
				[]Source{src("fluent-bit", "020-out.conf", "tenant override\n", 1)})
			e.srv.serve(full)
			s := e.syncer()
			e.once(s)
			before := readDir(t, e.fb)
			if len(before) != 2 {
				t.Fatalf("applied %v (%s)", before, s.rejection)
			}
			applied, err := s.handle(context.Background(), keepOnly(full, keep))
			if err != nil {
				t.Fatal(err)
			}
			if applied || s.st.State != StateFailed || !strings.Contains(s.rejection, "manifest") {
				t.Fatalf("applied=%v state=%s rejection=%q", applied, s.st.State, s.rejection)
			}
			if after := readDir(t, e.fb); !maps.Equal(before, after) {
				t.Fatalf("directory changed: %v -> %v", before, after)
			}
		})
	}
}
