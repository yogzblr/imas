package localact

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func patch(t *testing.T, file, content string, ops ...map[string]any) (string, error) {
	t.Helper()
	env := testEnv(t)
	p := filepath.Join(t.TempDir(), file)
	write(t, p, content)
	list := make([]any, len(ops))
	for i, o := range ops {
		list[i] = o
	}
	_, err := call(t, context.Background(), env, "config-patch", map[string]any{"file": p, "operations": list})
	b, _ := os.ReadFile(p)
	return string(b), err
}

func TestParsePath(t *testing.T) {
	for in, want := range map[string]string{
		"a":        "a",
		"a.b.c":    "a b c",
		"a.b[0].c": "a b [0] c",
		`a\.b.c`:   "a.b c",
		"a[1][2]":  "a [1] [2]",
		"[0].x":    "[0] x",
		`a\[0\]`:   "a[0]",
		`a\\b`:     `a\b`,
	} {
		segs, err := parsePath(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		var got []string
		for _, s := range segs {
			if s.isIdx {
				got = append(got, "["+string(rune('0'+s.index))+"]")
			} else {
				got = append(got, s.key)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q = %q, want %q", in, strings.Join(got, " "), want)
		}
	}
	for _, bad := range []string{"", ".", "a.", ".a", "a..b", "a[", "a[x]", "a[-1]", "a[0]b", `a\`} {
		if _, err := parsePath(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPatchYAMLKeepsCommentsOrderAndQuotes(t *testing.T) {
	in := `# top comment
server:
  host: "old.example"   # the host
  port: 80
  tags:
    - a
    - b
# trailing
db:
  user: admin
`
	got, err := patch(t, "c.yaml", in,
		map[string]any{"path": "server.host", "value": "new.example"},
		map[string]any{"path": "server.port", "value": 8080},
		map[string]any{"path": "server.tags[1]", "value": "B"},
		map[string]any{"path": "server.tags[2]", "value": "c"},
		map[string]any{"path": "db.user", "delete": true},
		map[string]any{"path": "db.opts.timeout", "value": 5},
		map[string]any{"path": "server.name", "value": "web"},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := `# top comment
server:
  host: "new.example" # the host
  port: 8080
  tags:
    - a
    - B
    - c
  name: web
# trailing
db:
  opts:
    timeout: 5
`
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestPatchYAMLTypedAndStringValues(t *testing.T) {
	got, err := patch(t, "c.yml", "a: 1\n",
		map[string]any{"path": "s", "value": "8080"},             // text stays text
		map[string]any{"path": "n", "json_value": "8080"},        // typed
		map[string]any{"path": "l", "json_value": `["x","y"]`},   // list
		map[string]any{"path": "o", "json_value": `{"k": true}`}, // object
		map[string]any{"path": "z", "value": nil},                // null
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"s: \"8080\"", "n: 8080", "- x", "k: true", "z: null"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestPatchYAMLIndentFollowsTheFile(t *testing.T) {
	got, err := patch(t, "c.yaml", "a:\n    b: 1\n", map[string]any{"path": "a.c", "value": 2})
	if err != nil || got != "a:\n    b: 1\n    c: 2\n" {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestPatchYAMLErrors(t *testing.T) {
	for name, c := range map[string]struct {
		content string
		op      map[string]any
	}{
		"key on list":    {"a: [1]\n", map[string]any{"path": "a.x", "value": 1}},
		"index on map":   {"a: {b: 1}\n", map[string]any{"path": "a[0]", "value": 1}},
		"index too far":  {"a: [1]\n", map[string]any{"path": "a[5]", "value": 1}},
		"two kinds":      {"a: 1\n", map[string]any{"path": "a", "value": 1, "delete": true}},
		"no kind":        {"a: 1\n", map[string]any{"path": "a"}},
		"bad json_value": {"a: 1\n", map[string]any{"path": "a", "json_value": "{"}},
		"not yaml":       {"a: [\n", map[string]any{"path": "a", "value": 1}},
		"two documents":  {"a: 1\n---\nb: 2\n", map[string]any{"path": "a", "value": 1}},
		"bad path":       {"a: 1\n", map[string]any{"path": "a..b", "value": 1}},
	} {
		if _, err := patch(t, "c.yaml", c.content, c.op); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A failed patch leaves the file as it was.
	env := testEnv(t)
	p := filepath.Join(t.TempDir(), "c.yaml")
	write(t, p, "a: 1\n")
	_, _ = call(t, context.Background(), env, "config-patch", map[string]any{"file": p, "operations": []any{
		map[string]any{"path": "a", "value": 2}, map[string]any{"path": "a[9]", "value": 3}}})
	if read(t, p) != "a: 1\n" {
		t.Fatalf("a failed patch changed the file: %q", read(t, p))
	}
}

func TestPatchYAMLDeleteIsIdempotent(t *testing.T) {
	got, err := patch(t, "c.yaml", "a: [1]\n", map[string]any{"path": "x.y.z", "delete": true}, map[string]any{"path": "a[3]", "delete": true})
	if err != nil || got != "a: [1]\n" {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestPatchJSONKeepsFormatting(t *testing.T) {
	in := "{\n    \"a\": 1,\n    \"list\": [1, 2],\n    \"x.y\": \"dot\"\n}\n"
	got, err := patch(t, "c.json", in,
		map[string]any{"path": "a", "value": 2},
		map[string]any{"path": "list[2]", "value": 3},
		map[string]any{"path": "n.m", "json_value": `{"k": [true]}`},
		map[string]any{"path": `x\.y`, "value": "dotted"},
		map[string]any{"path": "list[0]", "delete": true},
	)
	if err != nil {
		t.Fatal(err)
	}
	// sjson edits in place: the parts it did not touch keep their layout.
	if !strings.Contains(got, "{\n    \"a\": 2,\n") {
		t.Fatalf("formatting lost:\n%s", got)
	}
	for path, want := range map[string]string{"a": "2", "list": "[2,3]", "n.m.k": "[true]", `x\.y`: "dotted"} {
		if v := gjson.Get(got, path); strings.ReplaceAll(strings.ReplaceAll(v.Raw, " ", ""), "\"", "") != strings.ReplaceAll(want, "\"", "") {
			t.Errorf("%s = %s, want %s\n%s", path, v.Raw, want, got)
		}
	}
	if !gjson.Valid(got) {
		t.Fatalf("invalid JSON:\n%s", got)
	}
	if _, err := patch(t, "c.json", in, map[string]any{"path": "list[7]", "value": 1}); err == nil {
		t.Fatal("index past the end accepted")
	}
	if _, err := patch(t, "c.json", "{not json", map[string]any{"path": "a", "value": 1}); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestPatchTOML(t *testing.T) {
	in := "title = \"x\"\n\n[server]\nport = 80\nhosts = [\"a\", \"b\"]\n"
	got, err := patch(t, "c.toml", in,
		map[string]any{"path": "server.port", "value": 8080},
		map[string]any{"path": "server.hosts[2]", "value": "c"},
		map[string]any{"path": "server.hosts[0]", "delete": true},
		map[string]any{"path": "title", "delete": true},
		map[string]any{"path": "db.user", "value": "u"},
		map[string]any{"path": "db.on", "json_value": "true"},
	)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"port = 8080", `hosts = ['b', 'c']`, `user = 'u'`, "on = true"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "title") {
		t.Errorf("title kept:\n%s", got)
	}
	if _, err := patch(t, "c.toml", "a = [", map[string]any{"path": "a", "value": 1}); err == nil {
		t.Fatal("invalid TOML accepted")
	}
}

func TestPatchFormatAndFileChecks(t *testing.T) {
	if _, err := patch(t, "c.conf", "a: 1\n", map[string]any{"path": "a", "value": 1}); err == nil {
		t.Fatal("format guessed from an unknown extension")
	}
	env := testEnv(t)
	if _, err := call(t, context.Background(), env, "config-patch", map[string]any{"file": filepath.Join(t.TempDir(), "none.yaml"), "operations": []any{map[string]any{"path": "a", "value": 1}}}); err == nil {
		t.Fatal("a missing file was created")
	}
	p := filepath.Join(t.TempDir(), "noext")
	write(t, p, "a: 1\n")
	if _, err := call(t, context.Background(), env, "config-patch", map[string]any{"file": p, "format": "yaml", "operations": []any{map[string]any{"path": "a", "value": 2}}}); err != nil {
		t.Fatal(err)
	}
	if read(t, p) != "a: 2\n" {
		t.Fatal(read(t, p))
	}
	if _, err := call(t, context.Background(), env, "config-patch", map[string]any{"file": p, "format": "xml", "operations": []any{map[string]any{"path": "a", "value": 2}}}); err == nil {
		t.Fatal("xml accepted")
	}
}

func TestPatchLeavesAnUnchangedFileAlone(t *testing.T) {
	env := testEnv(t)
	p := filepath.Join(t.TempDir(), "c.json")
	write(t, p, "{\"a\":1}")
	before, _ := os.Stat(p)
	if _, err := call(t, context.Background(), env, "config-patch", map[string]any{"file": p, "operations": []any{map[string]any{"path": "a", "value": 1}}}); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(p)
	if !os.SameFile(before, after) {
		t.Fatal("an unchanged file was replaced")
	}
}
