package configsync

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	opts BuildOptions
	now  time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	return &fixture{pub: pub, priv: priv, now: now, opts: BuildOptions{
		KeyID: "k1", Key: priv, Tenant: "acme", Group: "web", Counter: 5,
		NotAfter: now.Add(time.Hour), ServerTime: now,
	}}
}

func (f *fixture) verifier(seen *State) Verifier {
	if seen == nil {
		seen = newState()
	}
	return Verifier{
		Tenant: "acme", Group: "web", Keys: map[string][]byte{"k1": f.pub},
		Installed: []string{"fluent-bit", "alloy", "otel-collector"}, Now: f.now, Seen: seen,
	}
}

func src(collector, name, content string, version int64) Source {
	return Source{collector, name, version, []byte(content)}
}

func (f *fixture) build(t *testing.T, shared, own []Source) Response {
	t.Helper()
	r, err := Build(f.opts, shared, own)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func mustFail(t *testing.T, v Verifier, r Response, want string) {
	t.Helper()
	_, err := v.Verify(r)
	if err == nil {
		t.Fatalf("accepted; want an error containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err, want)
	}
}

func TestVerifyAcceptsAndMerges(t *testing.T) {
	f := newFixture(t)
	r := f.build(t,
		[]Source{src("fluent-bit", "010-shared.conf", "shared\n", 1), src("fluent-bit", "020-both.conf", "from shared\n", 1)},
		[]Source{src("fluent-bit", "020-both.conf", "from tenant\n", 3), src("alloy", "010-own.alloy", "own\n", 1)})
	set, err := f.verifier(nil).Verify(r)
	if err != nil {
		t.Fatal(err)
	}
	fb := set.Files["fluent-bit"]
	if len(fb) != 2 || fb[0].Name != "010-shared.conf" || string(fb[1].Content) != "from tenant\n" || fb[1].Tenant != "acme" {
		t.Fatalf("merge wrong: %+v", fb)
	}
	if len(set.Files["alloy"]) != 1 {
		t.Fatal("alloy file missing")
	}
	want := SetHash([]Entry{
		{"fluent-bit", "010-shared.conf", ContentHash([]byte("shared\n"))},
		{"fluent-bit", "020-both.conf", ContentHash([]byte("from tenant\n"))},
		{"alloy", "010-own.alloy", ContentHash([]byte("own\n"))},
	})
	if set.Hash != want {
		t.Fatal("set hash is not over the merged files")
	}
}

func TestVerifyBinaryContent(t *testing.T) {
	f := newFixture(t)
	r := f.build(t, nil, []Source{{"alloy", "010-x", 1, []byte{0xff, 0x00, 0x01}}})
	if r.Files[0].Encoding != "base64" {
		t.Fatal("binary content should be base64")
	}
	set, err := f.verifier(nil).Verify(r)
	if err != nil || string(set.Files["alloy"][0].Content) != "\xff\x00\x01" {
		t.Fatalf("%v", err)
	}
}

func TestVerifyEmptySet(t *testing.T) {
	f := newFixture(t)
	set, err := f.verifier(nil).Verify(f.build(t, nil, nil))
	if err != nil || set.Hash != SetHash(nil) {
		t.Fatalf("empty set: %v", err)
	}
}

// Check 8: what must be refused.
func TestVerifyRefuses(t *testing.T) {
	base := func(f *fixture, t *testing.T) Response {
		return f.build(t, nil, []Source{src("fluent-bit", "010-a.conf", "a\n", 2), src("alloy", "010-b.alloy", "b\n", 2)})
	}
	cases := []struct {
		name string
		want string
		do   func(f *fixture, r *Response, v *Verifier)
	}{
		{"file content changed", "does not match its sha256", func(f *fixture, r *Response, v *Verifier) { r.Files[0].Content = "evil\n" }},
		{"file signature", "bad signature", func(f *fixture, r *Response, v *Verifier) { r.Files[0].Signature[0] ^= 1 }},
		{"file version tampered", "bad signature", func(f *fixture, r *Response, v *Verifier) { r.Files[0].Version++ }},
		{"file tenant tampered", "bad signature", func(f *fixture, r *Response, v *Verifier) { r.Files[0].Tenant = "*" }},
		{"manifest signature", "manifest: bad signature", func(f *fixture, r *Response, v *Verifier) { r.Manifests[0].Signature[3] ^= 1 }},
		{"manifest counter tampered", "manifest: bad signature", func(f *fixture, r *Response, v *Verifier) { r.Manifests[0].Counter++ }},
		{"unknown file key", "unknown key", func(f *fixture, r *Response, v *Verifier) { r.Files[1].KeyID = "other" }},
		{"unknown manifest key", "unknown key", func(f *fixture, r *Response, v *Verifier) { r.Manifests[0].KeyID = "other" }},
		{"missing key set", "unknown key", func(f *fixture, r *Response, v *Verifier) { v.Keys = map[string][]byte{} }},
		{"missing file", "was not sent", func(f *fixture, r *Response, v *Verifier) { r.Files = r.Files[:1] }},
		{"extra file", "no manifest lists", func(f *fixture, r *Response, v *Verifier) {
			x, _ := SignFile(f.priv, File{Tenant: "acme", Collector: "alloy", Name: "030-x.alloy", Encoding: "utf-8", Content: "x", SHA256: ContentHash([]byte("x")), Version: 1, KeyID: "k1"}, "web")
			r.Files = append(r.Files, x)
		}},
		{"file listed under other version", "does not match the manifest", func(f *fixture, r *Response, v *Verifier) {
			x, _ := SignFile(f.priv, File{Tenant: "acme", Collector: "fluent-bit", Name: "010-a.conf", Encoding: "utf-8", Content: "a\n", SHA256: ContentHash([]byte("a\n")), Version: 9, KeyID: "k1"}, "web")
			r.Files[1] = x
		}},
		{"file duplicated", "sent twice", func(f *fixture, r *Response, v *Verifier) { r.Files = append(r.Files, r.Files[0]) }},
		{"wrong set hash", "set hash", func(f *fixture, r *Response, v *Verifier) { r.Hash = strings.Repeat("0", 64) }},
		{"wrong tenant manifest", "another tenant", func(f *fixture, r *Response, v *Verifier) { v.Tenant = "other" }},
		{"manifest of another tenant", "another tenant", func(f *fixture, r *Response, v *Verifier) {
			o := f.opts
			o.Tenant = "rival"
			r2, _ := Build(o, nil, []Source{src("alloy", "010-b.alloy", "b\n", 2)})
			*r = r2
		}},
		{"wrong group", "another group", func(f *fixture, r *Response, v *Verifier) { v.Group = "db" }},
		{"collector not installed", "not installed", func(f *fixture, r *Response, v *Verifier) { v.Installed = []string{"alloy"} }},
		{"no manifest", "manifests", func(f *fixture, r *Response, v *Verifier) { r.Manifests = nil }},
		{"bad file name", "bad name", func(f *fixture, r *Response, v *Verifier) { r.Files[0].Name = "../evil" }},
		{"unknown encoding", "unknown encoding", func(f *fixture, r *Response, v *Verifier) { r.Files[0].Encoding = "gzip" }},
		{"older counter", "lower than", func(f *fixture, r *Response, v *Verifier) {
			v.Seen.Manifests["acme/web"] = SeenManifest{Counter: 6}
		}},
		{"older file version", "lower than", func(f *fixture, r *Response, v *Verifier) {
			v.Seen.Files["acme/alloy/010-b.alloy"] = SeenFile{Version: 3}
		}},
		{"counter reused for other files", "reused", func(f *fixture, r *Response, v *Verifier) {
			v.Seen.Manifests["acme/web"] = SeenManifest{Counter: 5, FilesHash: "x"}
		}},
		{"version reused for other content", "reused", func(f *fixture, r *Response, v *Verifier) {
			v.Seen.Files["acme/alloy/010-b.alloy"] = SeenFile{Version: 2, SHA256: strings.Repeat("a", 64)}
		}},
		{"expired manifest", "expired", func(f *fixture, r *Response, v *Verifier) { v.Now = f.now.Add(2 * time.Hour) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			r := base(f, t)
			v := f.verifier(nil)
			c.do(f, &r, &v)
			mustFail(t, v, r, c.want)
		})
	}
}

func TestVerifyExpiredIsStale(t *testing.T) {
	f := newFixture(t)
	r := f.build(t, nil, nil)
	v := f.verifier(nil)
	v.Now = f.now.Add(2 * time.Hour)
	if _, err := v.Verify(r); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v, want ErrExpired", err)
	}
	// An expired manifest with a bad signature is not "stale": it is refused.
	r.Manifests[0].Signature[0] ^= 1
	if _, err := v.Verify(r); errors.Is(err, ErrExpired) {
		t.Fatal("unsigned manifest reported as merely expired")
	}
}

func TestVerifyEqualCounterAndVersionAllowed(t *testing.T) {
	f := newFixture(t)
	r := f.build(t, nil, []Source{src("alloy", "010-b.alloy", "b\n", 2)})
	set, err := f.verifier(nil).Verify(r)
	if err != nil {
		t.Fatal(err)
	}
	st := newState()
	if err := st.remember(set); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier(st).Verify(r); err != nil {
		t.Fatalf("the same set again: %v", err)
	}
	// Seen values keep tenants apart.
	if _, ok := st.Files["acme/alloy/010-b.alloy"]; !ok {
		t.Fatalf("state keys: %v", st.Files)
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := newState()
	st.Hash = "h"
	st.Files["acme/alloy/010-a"] = SeenFile{Version: 3, SHA256: "s"}
	if err := st.save(dir); err != nil {
		t.Fatal(err)
	}
	got, err := loadState(dir)
	if err != nil || got.Hash != "h" || got.Files["acme/alloy/010-a"].Version != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	// A corrupt file is an error, not an empty state that forgets versions.
	if err := writeFile(statePath(dir), "{"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(dir); err == nil {
		t.Fatal("corrupt state accepted")
	}
}
