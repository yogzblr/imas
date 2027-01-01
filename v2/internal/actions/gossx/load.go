package gossx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/goss-org/goss"
	"go.yaml.in/yaml/v3"
	gossyaml "gopkg.in/yaml.v3"
)

// loaded is a gossfile with its "gossfile:" includes merged in.
type loaded struct {
	goss     goss.GossConfig
	registry map[string]*registrySpec
	features map[string]*featureSpec
}

func (l *loaded) tests() int {
	return len(l.goss.Resources()) + len(l.registry) + len(l.features)
}

// loader reads gossfiles as goss v0.4.10 does (getGossConfig and
// mergeJSONData, which are not exported), with goss's own template filter and
// types. goss's loader cannot be used: it gives no way to see each included
// file before it is parsed, which the refusal of unsupported types and the two
// types goss does not know need.
type loader struct {
	goos   string
	filter goss.TemplateFilter
}

// refusedError marks a resource this OS does not support.
type refusedError struct{ msg string }

func (e *refusedError) Error() string { return e.msg }

// memSpecs holds gossfiles that are given as text, by the name under which
// the loader is asked for them. The job's gossfile is kept here, in memory,
// and is never written to disk: the loader is the agent's own code and is the
// only reader.
var memSpecs sync.Map

// keepSpec stores text and returns the name to pass to load. The name is in a
// directory that does not exist, so a relative "gossfile:" include in it finds nothing
// in it, as it did when the file lived in an empty temporary directory.
func keepSpec(text string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	// Under the temporary directory, as the file was, so that an include
	// such as "../other.yaml" means what it did.
	name := filepath.Join(os.TempDir(), "imas-goss-"+hex.EncodeToString(b[:]), "goss.yaml")
	memSpecs.Store(name, text)
	return name
}

func dropSpec(name string) { memSpecs.Delete(name) }

func load(goos, spec, inlineVars string) (*loaded, error) {
	filter, err := goss.NewTemplateFilter("", inlineVars)
	if err != nil {
		return nil, err
	}
	l := loader{goos: goos, filter: filter}
	return l.file(spec, 0)
}

// maxDepth is goss's limit on nested includes.
const maxDepth = 50

func (l loader) file(path string, depth int) (*loaded, error) {
	var data []byte
	var err error
	if text, ok := memSpecs.Load(path); ok {
		data = []byte(text.(string))
	} else if data, err = os.ReadFile(path); err != nil {
		return nil, fmt.Errorf("file error: %w", err)
	}
	data, err = l.filter(data)
	if err != nil {
		return nil, err
	}
	doc, err := l.document(data)
	if err != nil {
		return nil, err
	}
	if depth++; depth >= maxDepth {
		return nil, errors.New("max depth of 50 reached, possibly due to dependency loop in goss file")
	}

	ret := &loaded{goss: *goss.NewGossConfig(), registry: map[string]*registrySpec{}, features: map[string]*featureSpec{}}
	ret.merge(doc)
	var keys []string
	for k := range doc.goss.Gossfiles {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		g := doc.goss.Gossfiles[k]
		fpath := g.GetGossfile()
		if !strings.HasPrefix(fpath, "/") {
			fpath = filepath.Join(filepath.Dir(path), fpath)
		}
		if g.GetSkip() {
			continue
		}
		matches, err := filepath.Glob(fpath)
		if err != nil {
			return nil, fmt.Errorf("error in expanding glob pattern: %w", err)
		}
		if matches == nil {
			return nil, fmt.Errorf("no matched files were found: %q", fpath)
		}
		for _, match := range matches {
			sub, err := l.file(match, depth)
			if err != nil {
				var refused *refusedError
				if errors.As(err, &refused) {
					return nil, err
				}
				return nil, fmt.Errorf("could not read json data in %s: %w", match, err)
			}
			ret.merge(sub)
		}
	}
	return ret, nil
}

// merge adds other's resources; other wins a duplicate, as in goss.
func (l *loaded) merge(other *loaded) {
	l.goss.Merge(other.goss)
	for k, v := range other.registry {
		l.registry[k] = v
	}
	for k, v := range other.features {
		l.features[k] = v
	}
}

// document parses one rendered file. goss parses every file as YAML here, the
// top one being goss.yaml.
func (l loader) document(data []byte) (*loaded, error) {
	if err := checkDocument(l.goos, data); err != nil {
		return nil, err
	}
	ret := &loaded{goss: *goss.NewGossConfig()}

	// The effective top level keys, with merge keys (<<) applied.
	var top map[string]gossyaml.Node
	if l.goos != "windows" || gossyaml.Unmarshal(data, &top) != nil || !hasOwnType(top) {
		if err := gossyaml.Unmarshal(data, &ret.goss); err != nil {
			return nil, err
		}
		return ret, nil
	}

	var err error
	if n, ok := top[registryType]; ok {
		if ret.registry, err = parseRegistry(n); err != nil {
			return nil, err
		}
		delete(top, registryType)
	}
	if n, ok := top[featureType]; ok {
		if ret.features, err = parseFeatures(n); err != nil {
			return nil, err
		}
		delete(top, featureType)
	}
	// What is left is goss's.
	rest := gossyaml.Node{Kind: gossyaml.MappingNode, Tag: "!!map"}
	for k, v := range top {
		rest.Content = append(rest.Content, &gossyaml.Node{Kind: gossyaml.ScalarNode, Tag: "!!str", Value: k}, &v)
	}
	if err := rest.Decode(&ret.goss); err != nil {
		return nil, err
	}
	return ret, nil
}

func hasOwnType(top map[string]gossyaml.Node) bool {
	_, r := top[registryType]
	_, f := top[featureType]
	return r || f
}

// checkDocument refuses the resource types of one rendered file that cannot be
// trusted, or do not exist, on this OS.
func checkDocument(goos string, rendered []byte) error {
	var doc map[string]any
	if yaml.Unmarshal(rendered, &doc) != nil {
		return nil // goss reports the parse error
	}
	for _, t := range unsupported(goos) {
		if _, ok := doc[t]; ok {
			return &refusedError{fmt.Sprintf("resource type %q is not supported on %s", t, goos)}
		}
	}
	return nil
}
