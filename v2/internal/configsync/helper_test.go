package configsync

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// The test binary doubles as a fake collector, so the tests run the same on
// Linux and Windows without shell scripts. "helper <mode> <args>":
//
//	validate <files...>  fails if a file contains BADSYNTAX
//	reload <dir>         fails if a file in dir contains FAILRELOAD; counts calls
//	health <dir>         fails if a file in dir contains UNHEALTHY
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "helper" {
		os.Exit(helper(os.Args[2], os.Args[3:]))
	}
	os.Exit(m.Run())
}

func anyFileHas(dir, needle string) bool {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if strings.Contains(string(data), needle) {
			return true
		}
	}
	return false
}

func helper(mode string, args []string) int {
	switch mode {
	case "validate":
		for _, f := range args {
			data, err := os.ReadFile(f)
			if err != nil || strings.Contains(string(data), "BADSYNTAX") {
				fmt.Println("syntax error in", filepath.Base(f))
				return 1
			}
		}
	case "validate-main": // like Fluent Bit: one main file with @INCLUDE lines
		data, err := os.ReadFile(args[0])
		if err != nil {
			return 1
		}
		for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			f, ok := strings.CutPrefix(l, "@INCLUDE ")
			if !ok {
				return 1
			}
			if b, err := os.ReadFile(f); err != nil || strings.Contains(string(b), "BADSYNTAX") {
				fmt.Println("syntax error in", filepath.Base(f))
				return 1
			}
		}
	case "reload":
		f, err := os.OpenFile(filepath.Clean(args[0])+".reloads", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err == nil {
			f.WriteString("x\n")
			f.Close()
		}
		if anyFileHas(args[0], "FAILRELOAD") {
			fmt.Println("reload refused")
			return 1
		}
	case "health":
		if anyFileHas(args[0], "UNHEALTHY") {
			fmt.Println("component unhealthy")
			return 1
		}
	}
	return 0
}

// fakeCollector is a collector driven by the helper above, using dir.
func fakeCollector(dir string) settings.Collector {
	exe, _ := os.Executable()
	return settings.Collector{
		ConfigDir:      dir,
		Validate:       settings.Step{Command: settings.Command{exe, "helper", "validate", "{file}"}},
		Reload:         &settings.Step{Command: settings.Command{exe, "helper", "reload", "{dir}"}},
		Health:         settings.Step{Command: settings.Command{exe, "helper", "health", "{dir}"}},
		TimeoutSeconds: 5,
	}
}

func reloads(t *testing.T, dir string) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(dir) + ".reloads")
	if err != nil {
		return 0
	}
	return strings.Count(string(data), "x\n")
}

func writeFile(path, content string) error { return os.WriteFile(path, []byte(content), 0o600) }
