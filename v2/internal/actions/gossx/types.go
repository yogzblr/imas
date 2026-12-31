package gossx

// The two resource types goss does not have. Their results are made with goss's
// matchers and are reported like its own.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/goss-org/goss/resource"
	gossyaml "gopkg.in/yaml.v3"
)

const (
	registryType = "registry"
	featureType  = "windows-feature"
)

// Registry and WindowsFeature are what goss's matchers report on. goss takes a
// result's type from the Go type name, and the embedded Matching gives the ID,
// title and meta, whose Go type goss does not export.
type Registry struct{ *resource.Matching }
type WindowsFeature struct{ *resource.Matching }

type common struct {
	title string
	meta  map[string]any
	skip  bool
}

func (c common) base(id string) *resource.Matching {
	m := &resource.Matching{Title: c.title}
	m.Meta = c.meta
	m.SetID(id)
	return m
}

func (c *common) decode(attr string, n gossyaml.Node) (known bool, err error) {
	switch attr {
	case "title":
		return true, n.Decode(&c.title)
	case "meta":
		return true, n.Decode(&c.meta)
	case "skip":
		return true, n.Decode(&c.skip)
	}
	return false, nil
}

type registrySpec struct {
	common
	key, hive, path string
	view            int // 64 or 32
	exists          any
	values          map[string]*valueSpec
}

// valueSpec holds the matchers for one value; a nil one is not checked.
type valueSpec struct{ exists, typ, data any }

type featureSpec struct {
	common
	name      string
	installed any
}

// section reads a resource type's map of resources to their attributes.
func section(typ string, n gossyaml.Node, each func(id string, attrs map[string]gossyaml.Node) error) error {
	var m map[string]map[string]gossyaml.Node
	if err := n.Decode(&m); err != nil {
		return fmt.Errorf("could not parse %s: %w", typ, err)
	}
	for id, attrs := range m {
		if attrs == nil {
			return fmt.Errorf("could not parse resource %s:%s", typ, id)
		}
		if err := each(id, attrs); err != nil {
			return fmt.Errorf("%s:%s: %w", typ, id, err)
		}
	}
	return nil
}

var hives = map[string]string{
	"HKLM": "HKLM", "HKEY_LOCAL_MACHINE": "HKLM",
	"HKCR": "HKCR", "HKEY_CLASSES_ROOT": "HKCR",
	"HKU": "HKU", "HKEY_USERS": "HKU",
	"HKCC": "HKCC", "HKEY_CURRENT_CONFIG": "HKCC",
}

func splitKey(key string) (hive, path string, err error) {
	head, path, _ := strings.Cut(strings.TrimSuffix(key, `\`), `\`)
	hive, ok := hives[strings.ToUpper(head)]
	if !ok {
		if h := strings.ToUpper(head); h == "HKCU" || h == "HKEY_CURRENT_USER" {
			return "", "", errors.New("HKCU is refused: it is the agent account's own hive; use HKU\\<SID>")
		}
		return "", "", errors.New("the key must start with HKLM, HKCR, HKU or HKCC")
	}
	// An empty part would be looked up as a key that is not there.
	if path != "" && slices.Contains(strings.Split(path, `\`), "") || strings.ContainsRune(path, 0) {
		return "", "", errors.New("the key has an empty part")
	}
	return hive, path, nil
}

func parseRegistry(n gossyaml.Node) (map[string]*registrySpec, error) {
	out := map[string]*registrySpec{}
	err := section(registryType, n, func(id string, attrs map[string]gossyaml.Node) error {
		s := &registrySpec{key: id, view: 64, values: map[string]*valueSpec{}}
		var err error
		if s.hive, s.path, err = splitKey(id); err != nil {
			return err
		}
		for attr, v := range attrs {
			known, err := s.decode(attr, v)
			if known {
				if err != nil {
					return err
				}
				continue
			}
			switch attr {
			case "exists":
				err = v.Decode(&s.exists)
			case "view":
				err = v.Decode(&s.view)
				if err == nil && s.view != 32 && s.view != 64 {
					err = errors.New("view must be 32 or 64")
				}
			case "values":
				err = s.parseValues(v)
			default:
				err = fmt.Errorf("invalid attribute %s", attr)
			}
			if err != nil {
				return err
			}
		}
		out[id] = s
		return nil
	})
	return out, err
}

func (s *registrySpec) parseValues(n gossyaml.Node) error {
	var m map[string]map[string]gossyaml.Node
	if err := n.Decode(&m); err != nil {
		return fmt.Errorf("values: %w", err)
	}
	for name, attrs := range m {
		v := &valueSpec{}
		for attr, node := range attrs {
			var to *any
			switch attr {
			case "exists":
				to = &v.exists
			case "type":
				to = &v.typ
			case "data":
				to = &v.data
			default:
				return fmt.Errorf("value %q: invalid attribute %s", name, attr)
			}
			if err := node.Decode(to); err != nil {
				return fmt.Errorf("value %q: %w", name, err)
			}
		}
		if v.exists == nil && v.typ == nil && v.data == nil {
			return fmt.Errorf("value %q: nothing to check: give exists, type or data", name)
		}
		s.values[name] = v
	}
	return nil
}

func parseFeatures(n gossyaml.Node) (map[string]*featureSpec, error) {
	out := map[string]*featureSpec{}
	err := section(featureType, n, func(id string, attrs map[string]gossyaml.Node) error {
		s := &featureSpec{name: id}
		for attr, v := range attrs {
			known, err := s.decode(attr, v)
			switch {
			case known:
			case attr == "installed":
				err = v.Decode(&s.installed)
			default:
				err = fmt.Errorf("invalid attribute %s", attr)
			}
			if err != nil {
				return err
			}
		}
		out[id] = s
		return nil
	})
	return out, err
}

func (s *featureSpec) validate(q *queries) []resource.TestResult {
	res := WindowsFeature{s.base(s.name)}
	installed := func() (bool, error) {
		all, err := q.features()
		if err != nil {
			return false, fmt.Errorf("cannot query Windows features: %w", err)
		}
		state, ok := all[strings.ToLower(s.name)]
		if !ok {
			return false, fmt.Errorf("unknown feature name %q on this edition of Windows", s.name)
		}
		return state.installed, state.err
	}
	return []resource.TestResult{resource.ValidateValue(res, "installed", s.installed, installed, s.skip)}
}

// registryKey is an open key.
type registryKey interface {
	// value returns found false, and no error, if the key has no such value.
	value(name string) (typ uint32, data []byte, found bool, err error)
	close()
}

// gate reports whether a resource's later checks are pointless, as goss does
// after "exists" and "installed".
func gate(r resource.TestResult) bool {
	return r.Err != nil || r.Result != resource.SUCCESS || r.MatcherResult.Actual == false
}

func (s *registrySpec) validate(h host) []resource.TestResult {
	res := Registry{s.base(s.key)}
	var key registryKey
	var openErr error
	if !s.skip {
		key, openErr = h.registryKey(s.hive, s.path, s.view)
		if openErr != nil {
			openErr = fmt.Errorf("cannot open the key: %w", openErr)
		}
		if key != nil {
			defer key.close()
		}
	}
	exists := func() (bool, error) { return key != nil, openErr }
	results := []resource.TestResult{resource.ValidateValue(res, "exists", s.exists, exists, s.skip)}
	skip := s.skip || gate(results[0])

	names := make([]string, 0, len(s.values))
	for name := range s.values {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		results = append(results, s.values[name].validate(res, key, name, skip)...)
	}
	return results
}

func (v *valueSpec) validate(res Registry, key registryKey, name string, skip bool) []resource.TestResult {
	var typ uint32
	var raw []byte
	var found bool
	var readErr error
	if !skip {
		typ, raw, found, readErr = key.value(name)
		if readErr != nil {
			readErr = fmt.Errorf("cannot read the value: %w", readErr)
		}
	}
	missing := func() error {
		if readErr == nil && !found {
			return errors.New("the value does not exist")
		}
		return readErr
	}
	label := name
	if label == "" {
		label = "(default)"
	}
	prop := "values." + label + "."

	var results []resource.TestResult
	if v.exists != nil {
		r := resource.ValidateValue(res, prop+"exists", v.exists,
			func() (bool, error) { return found, readErr }, skip)
		results = append(results, r)
		skip = skip || gate(r)
	}
	if v.typ != nil {
		results = append(results, resource.ValidateValue(res, prop+"type", v.typ,
			func() (string, error) { return typeName(typ), missing() }, skip))
	}
	if v.data != nil {
		results = append(results, resource.ValidateValue(res, prop+"data", v.data,
			func() (any, error) {
				if err := missing(); err != nil {
					return nil, err
				}
				return decodeData(typ, raw)
			}, skip))
	}
	return results
}

var typeNames = []string{"REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD",
	"REG_DWORD_BIG_ENDIAN", "REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST",
	"REG_FULL_RESOURCE_DESCRIPTOR", "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD"}

func typeName(t uint32) string {
	if int64(t) < int64(len(typeNames)) {
		return typeNames[t]
	}
	return fmt.Sprintf("REG_%d", t)
}

// decodeData turns a value's bytes into what the matchers compare: a string, a
// list of strings, a number, or lower case hex for other types. An expandable
// string is not expanded.
func decodeData(typ uint32, raw []byte) (any, error) {
	bad := fmt.Errorf("the data is not a valid %s", typeName(typ))
	switch typeName(typ) {
	case "REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ":
		if len(raw)%2 != 0 {
			return nil, bad
		}
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(raw[2*i:])
		}
		s := string(utf16.Decode(u))
		if typeName(typ) != "REG_MULTI_SZ" {
			s, _, _ = strings.Cut(s, "\x00")
			return s, nil
		}
		if s = strings.TrimRight(s, "\x00"); s == "" {
			return []string{}, nil
		}
		return strings.Split(s, "\x00"), nil
	case "REG_DWORD", "REG_DWORD_BIG_ENDIAN":
		if len(raw) != 4 {
			return nil, bad
		}
		if typeName(typ) == "REG_DWORD" {
			return int(binary.LittleEndian.Uint32(raw)), nil
		}
		return int(binary.BigEndian.Uint32(raw)), nil
	case "REG_QWORD":
		if len(raw) != 8 {
			return nil, bad
		}
		n := binary.LittleEndian.Uint64(raw)
		if n > 1<<63-1 {
			return n, nil
		}
		return int(n), nil
	}
	return hex.EncodeToString(raw), nil
}
