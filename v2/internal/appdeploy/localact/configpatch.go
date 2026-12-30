package localact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"go.yaml.in/yaml/v3"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/appdeploy/tmpl"
)

type patchOp struct {
	Path string `json:"path"`
	// Value is the new value. Text from a template is text; to write a
	// number, boolean, list or object from a parameter, give JSONValue.
	Value json.RawMessage `json:"value,omitempty"`
	// JSONValue is a JSON document that becomes the value, typed.
	JSONValue string `json:"json_value,omitempty"`
	Delete    bool   `json:"delete,omitempty"`
}

type patchArgs struct {
	File       string    `json:"file"`
	Format     string    `json:"format,omitempty"`
	Operations []patchOp `json:"operations"`
}

const maxPatchFile = 32 << 20

func init() { register("config-patch", []string{"file", "operations"}, runPatch) }

// seg is one step of a path: a key or an array index.
type seg struct {
	key   string
	index int
	isIdx bool
}

// parsePath reads a.b[0].c. A backslash makes the next character literal, so
// a\.b is the one key "a.b".
func parsePath(p string) ([]seg, error) {
	var segs []seg
	var key strings.Builder
	haveKey, afterIndex := false, false
	flush := func() {
		if haveKey {
			segs = append(segs, seg{key: key.String()})
		}
		key.Reset()
		haveKey = false
	}
	for i := 0; i < len(p); i++ {
		switch c := p[i]; c {
		case '\\':
			if i+1 >= len(p) {
				return nil, errors.New("path ends with a backslash")
			}
			i++
			key.WriteByte(p[i])
			haveKey, afterIndex = true, false
		case '.':
			if !haveKey && !afterIndex {
				return nil, errors.New("empty path segment")
			}
			flush()
			afterIndex = false
			if i == len(p)-1 {
				return nil, errors.New("path ends with a dot")
			}
		case '[':
			flush()
			end := strings.IndexByte(p[i:], ']')
			if end < 0 {
				return nil, errors.New("unclosed [")
			}
			n, err := strconv.Atoi(p[i+1 : i+end])
			if err != nil || n < 0 {
				return nil, errors.New("an index must be a whole number, 0 or more")
			}
			segs = append(segs, seg{index: n, isIdx: true})
			i += end
			afterIndex = true
		default:
			if afterIndex {
				return nil, errors.New("expected . or [ after ]")
			}
			key.WriteByte(c)
			haveKey = true
		}
	}
	flush()
	if len(segs) == 0 {
		return nil, errors.New("empty path")
	}
	return segs, nil
}

func (o patchOp) value() (any, error) {
	set := 0
	if o.Value != nil {
		set++
	}
	if o.JSONValue != "" {
		set++
	}
	if o.Delete {
		set++
	}
	if set != 1 {
		return nil, errors.New("give exactly one of value, json_value and delete")
	}
	var v any
	switch {
	case o.Value != nil:
		if err := tmpl.UnmarshalJSON(o.Value, &v); err != nil {
			return nil, errors.New("value is not valid")
		}
	case o.JSONValue != "":
		if err := tmpl.UnmarshalJSON([]byte(o.JSONValue), &v); err != nil {
			return nil, errors.New("json_value is not valid JSON")
		}
	}
	return v, nil
}

func formatOf(explicit, file string) (string, error) {
	f := strings.ToLower(explicit)
	if f == "" {
		switch strings.ToLower(filepath.Ext(file)) {
		case ".yaml", ".yml":
			f = "yaml"
		case ".json":
			f = "json"
		case ".toml":
			f = "toml"
		}
	}
	switch f {
	case "yaml", "json", "toml":
		return f, nil
	case "":
		return "", errors.New("format is required: yaml, json or toml")
	}
	return "", fmt.Errorf("unknown format %q", explicit)
}

func runPatch(ctx context.Context, env registry.Env, a patchArgs) (registry.Output, error) {
	fail := func(err error) (registry.Output, error) {
		return registry.Output{}, fmt.Errorf("config-patch: %w", err)
	}
	path, err := writeTo(env, a.File)
	if err != nil {
		return fail(err)
	}
	format, err := formatOf(a.Format, a.File)
	if err != nil {
		return fail(err)
	}
	if len(a.Operations) == 0 {
		return fail(errors.New("operations is empty"))
	}
	mode := os.FileMode(0o644)
	var data []byte
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
		f, err := os.Open(path)
		if err != nil {
			return fail(err)
		}
		data, err = readLimited(f, maxPatchFile)
		f.Close()
		if err != nil {
			return fail(fmt.Errorf("file: %w", err))
		}
	} else {
		return fail(errors.New("file does not exist"))
	}
	type step struct {
		segs  []seg
		value any
		del   bool
	}
	steps := make([]step, len(a.Operations))
	for i, op := range a.Operations {
		segs, err := parsePath(op.Path)
		if err != nil {
			return fail(fmt.Errorf("operation %d: path: %w", i+1, err))
		}
		v, err := op.value()
		if err != nil {
			return fail(fmt.Errorf("operation %d: %w", i+1, err))
		}
		steps[i] = step{segs, v, op.Delete}
	}
	var out []byte
	switch format {
	case "yaml":
		out, err = patchYAML(data, func(p yamlPatcher) error {
			for i, s := range steps {
				if e := p.apply(s.segs, s.value, s.del); e != nil {
					return fmt.Errorf("operation %d: %w", i+1, e)
				}
			}
			return nil
		})
	case "json":
		out, err = patchJSON(data, func(cur []byte) ([]byte, error) {
			for i, s := range steps {
				var e error
				if cur, e = jsonApply(cur, s.segs, s.value, s.del); e != nil {
					return nil, fmt.Errorf("operation %d: %w", i+1, e)
				}
			}
			return cur, nil
		})
	case "toml":
		out, err = patchTOML(data, func(root map[string]any) error {
			for i, s := range steps {
				if e := tomlApply(root, s.segs, s.value, s.del); e != nil {
					return fmt.Errorf("operation %d: %w", i+1, e)
				}
			}
			return nil
		})
	}
	if err != nil {
		return fail(err)
	}
	if bytes.Equal(out, data) {
		return registry.Output{}, nil // nothing to change; leave the file alone
	}
	if err := writeFileAtomic(env, path, out, mode); err != nil {
		return fail(errPath(err))
	}
	return registry.Output{}, nil
}

// ---- JSON: sjson keeps the file's formatting ----

func sjsonPath(segs []seg) string {
	var b strings.Builder
	for i, s := range segs {
		if i > 0 {
			b.WriteByte('.')
		}
		if s.isIdx {
			b.WriteString(strconv.Itoa(s.index))
			continue
		}
		for _, c := range s.key {
			if strings.ContainsRune(`.*?|#@\:!=<>%"`, c) {
				b.WriteByte('\\')
			}
			b.WriteRune(c)
		}
	}
	return b.String()
}

func patchJSON(data []byte, f func([]byte) ([]byte, error)) ([]byte, error) {
	if !gjson.ValidBytes(data) {
		return nil, errors.New("file is not valid JSON")
	}
	return f(data)
}

func jsonApply(doc []byte, segs []seg, v any, del bool) ([]byte, error) {
	path := sjsonPath(segs)
	if del {
		return sjson.DeleteBytes(doc, path)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, errors.New("value cannot be written as JSON")
	}
	// An index past the end would be padded with nulls; an exact append is the
	// only extension allowed.
	if last := segs[len(segs)-1]; last.isIdx {
		parent := sjsonPath(segs[:len(segs)-1])
		var arr gjson.Result
		if parent == "" {
			arr = gjson.ParseBytes(doc)
		} else {
			arr = gjson.GetBytes(doc, parent)
		}
		if arr.Exists() && arr.IsArray() {
			n := len(arr.Array())
			switch {
			case last.index > n:
				return nil, fmt.Errorf("index %d is past the end of the list", last.index)
			case last.index == n:
				path = strings.TrimSuffix(path, strconv.Itoa(last.index)) + "-1"
			}
		}
	}
	return sjson.SetRawBytes(doc, path, raw)
}

// ---- TOML: comments are lost, as documented ----

func patchTOML(data []byte, f func(map[string]any) error) ([]byte, error) {
	var root map[string]any
	if err := toml.Unmarshal(data, &root); err != nil {
		return nil, errors.New("file is not valid TOML")
	}
	if root == nil {
		root = map[string]any{}
	}
	if err := f(root); err != nil {
		return nil, err
	}
	return toml.Marshal(root)
}

func tomlApply(root map[string]any, segs []seg, v any, del bool) error {
	var cur any = root
	// set stores into the parent of the next step.
	var parentSet func(any)
	for i, s := range segs {
		last := i == len(segs)-1
		switch c := cur.(type) {
		case map[string]any:
			if s.isIdx {
				return fmt.Errorf("[%d] used on a table", s.index)
			}
			if last {
				if del {
					delete(c, s.key)
				} else {
					c[s.key] = v
				}
				return nil
			}
			next, ok := c[s.key]
			if !ok {
				if del {
					return nil
				}
				if segs[i+1].isIdx {
					next = []any{}
				} else {
					next = map[string]any{}
				}
				c[s.key] = next
			}
			key := s.key
			parentSet = func(n any) { c[key] = n }
			cur = next
		case []any:
			if !s.isIdx {
				return fmt.Errorf("key %q used on an array", s.key)
			}
			switch {
			case s.index < len(c):
				if last {
					if del {
						// Removing shifts the rest; set the parent to the shorter slice.
						parentSet(append(c[:s.index:s.index], c[s.index+1:]...))
					} else {
						c[s.index] = v
					}
					return nil
				}
				idx := s.index
				parentSet = func(n any) { c[idx] = n }
				cur = c[s.index]
			case s.index == len(c) && !del:
				var n any = v
				if !last {
					if segs[i+1].isIdx {
						n = []any{}
					} else {
						n = map[string]any{}
					}
				}
				c = append(c, n)
				parentSet(c)
				if last {
					return nil
				}
				idx := s.index
				parentSet = func(x any) { c[idx] = x }
				cur = n
			case del:
				return nil
			default:
				return fmt.Errorf("index %d is past the end of the array", s.index)
			}
		default:
			return errors.New("the path goes through a value that is not a table or array")
		}
	}
	return nil
}

// ---- YAML: yaml.Node keeps comments and order ----

type yamlPatcher struct{ root *yaml.Node }

func patchYAML(data []byte, f func(yamlPatcher) error) ([]byte, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.New("file is not valid YAML")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("file holds more than one YAML document")
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	if err := f(yamlPatcher{root: doc.Content[0]}); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(guessIndent(data))
	if err := enc.Encode(&doc); err != nil {
		return nil, errors.New("cannot write YAML")
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// guessIndent copies the file's own indentation: the step of its first
// nested mapping key.
func guessIndent(data []byte) int {
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimLeft(line, " ")
		n := len(line) - len(trimmed)
		if n > 0 && trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "- ") {
			if n > 8 {
				break
			}
			return n
		}
	}
	return 2
}

func (p yamlPatcher) apply(segs []seg, v any, del bool) error {
	cur := p.root
	for i, s := range segs {
		last := i == len(segs)-1
		if cur.Kind == yaml.AliasNode {
			return errors.New("the path goes through a YAML alias")
		}
		switch {
		case !s.isIdx:
			if cur.Kind != yaml.MappingNode {
				return fmt.Errorf("key %q used on something that is not a mapping", s.key)
			}
			idx := -1
			for k := 0; k+1 < len(cur.Content); k += 2 {
				if cur.Content[k].Value == s.key {
					idx = k
					break
				}
			}
			if last {
				if del {
					if idx >= 0 {
						cur.Content = append(cur.Content[:idx], cur.Content[idx+2:]...)
					}
					return nil
				}
				n, err := yamlValue(v)
				if err != nil {
					return err
				}
				if idx < 0 {
					key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s.key}
					cur.Content = append(cur.Content, key, n)
				} else {
					replace(cur.Content[idx+1], n)
				}
				return nil
			}
			if idx < 0 {
				if del {
					return nil
				}
				child := newContainer(segs[i+1])
				cur.Content = append(cur.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s.key}, child)
				cur = child
			} else {
				cur = cur.Content[idx+1]
			}
		default:
			if cur.Kind != yaml.SequenceNode {
				return fmt.Errorf("[%d] used on something that is not a list", s.index)
			}
			n := len(cur.Content)
			if last {
				switch {
				case del:
					if s.index < n {
						cur.Content = append(cur.Content[:s.index], cur.Content[s.index+1:]...)
					}
					return nil
				case s.index < n:
					nv, err := yamlValue(v)
					if err != nil {
						return err
					}
					replace(cur.Content[s.index], nv)
				case s.index == n:
					nv, err := yamlValue(v)
					if err != nil {
						return err
					}
					cur.Content = append(cur.Content, nv)
				default:
					return fmt.Errorf("index %d is past the end of the list", s.index)
				}
				return nil
			}
			switch {
			case s.index < n:
				cur = cur.Content[s.index]
			case s.index == n && !del:
				child := newContainer(segs[i+1])
				cur.Content = append(cur.Content, child)
				cur = child
			case del:
				return nil
			default:
				return fmt.Errorf("index %d is past the end of the list", s.index)
			}
		}
	}
	return nil
}

func newContainer(next seg) *yaml.Node {
	if next.isIdx {
		return &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
}

func yamlValue(v any) (*yaml.Node, error) {
	var n yaml.Node
	if err := n.Encode(v); err != nil {
		return nil, errors.New("value cannot be written as YAML")
	}
	return &n, nil
}

// replace puts nv where old was, keeping old's comments, and its quoting when
// both are text.
func replace(old, nv *yaml.Node) {
	head, line, foot := old.HeadComment, old.LineComment, old.FootComment
	style := old.Style
	scalarText := old.Kind == yaml.ScalarNode && nv.Kind == yaml.ScalarNode && nv.Tag == "!!str" && old.Tag == "!!str"
	*old = *nv
	old.HeadComment, old.LineComment, old.FootComment = head, line, foot
	if scalarText {
		old.Style = style
	}
}
