package main

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"

	"go.yaml.in/yaml/v3"
)

func init() { register("inspect", "<dir>", inspect) }

type manifest struct {
	Name            string `yaml:"name"`
	Version         string `yaml:"version"`
	DefaultWorkflow string `yaml:"default_workflow"`
	Params          map[string]struct {
		Type     string `yaml:"type"`
		Required bool   `yaml:"required"`
		Default  any    `yaml:"default"`
	} `yaml:"params"`
	Workflows map[string]string `yaml:"workflows"`
}

// inspect helps authoring. It is not the engine's validation.
func inspect(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	if err := parse(fs, args, 1); err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(fs.Arg(0), "manifest.yaml"))
	if err != nil {
		return err
	}
	var m manifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("manifest.yaml: %w", err)
	}
	fmt.Fprintf(stdout, "name: %s\nversion: %s\nparameters:\n", m.Name, m.Version)
	for _, name := range slices.Sorted(maps.Keys(m.Params)) {
		p := m.Params[name]
		fmt.Fprintf(stdout, "  %s: %s", name, p.Type)
		if p.Required {
			fmt.Fprint(stdout, ", required")
		}
		if p.Default != nil {
			fmt.Fprintf(stdout, ", default %v", p.Default)
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintln(stdout, "workflows:")
	for _, name := range slices.Sorted(maps.Keys(m.Workflows)) {
		mark := ""
		if name == m.DefaultWorkflow {
			mark = " (default)"
		}
		fmt.Fprintf(stdout, "  %s: %s%s\n", name, m.Workflows[name], mark)
	}
	return nil
}
