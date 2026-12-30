package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// LoadConfig reads updater.json. It refuses a file that others can read or
// write, one with a field it does not know, and one that lacks what an update
// needs. Relative paths are resolved against the file's directory.
func LoadConfig(path string) (settings.Updater, error) {
	var c settings.Updater
	info, err := os.Stat(path)
	if err != nil {
		return c, err
	}
	// Windows access lists are checked for agent.json by stream A (step 2);
	// this file is not covered there. See docs/G.md.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return c, fmt.Errorf("%s holds private keys: set its mode to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := strictDecode(data, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return c, err
	}
	base := filepath.Dir(abs)
	fix := func(p *string) {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
	}
	for _, p := range []*string{&c.AgentPath, &c.AgentConfig, &c.StateDir, &c.LockFile, &c.HealthFile, &c.CAFile} {
		fix(p)
	}
	if strings.Contains(c.Repository, "://") && !strings.HasPrefix(c.Repository, "https://") {
		return c, fmt.Errorf("%s: repository must be a folder or an https URL", path)
	}
	if !strings.HasPrefix(c.Repository, "https://") {
		fix(&c.Repository)
	}
	if c.ServiceName == "" {
		c.ServiceName = settings.DefaultServiceName
	}
	if err := validateConfig(c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func validateConfig(c settings.Updater) error {
	switch {
	case c.Tenant == "" || c.Group == "" || c.AgentID == "" || c.Ring == "":
		return errors.New("tenant, group, agent_id and ring are required")
	case c.Repository == "" || c.AgentPath == "" || c.AgentConfig == "" || c.StateDir == "" || c.LockFile == "" || c.HealthFile == "":
		return errors.New("repository, agent_path, agent_config, state_dir, lock_file and health_file are required")
	case len(c.ReleaseKeys) == 0 || len(c.EncKeys) == 0:
		return errors.New("release_keys and enc_keys are required")
	}
	if strings.Contains(c.Repository, "://") && !strings.HasPrefix(c.Repository, "https://") {
		return errors.New("repository must be a folder or an https URL")
	}
	if c.StablePeriodSeconds < 0 {
		return errors.New("stable_period_seconds is negative")
	}
	for id, k := range c.ReleaseKeys {
		if len(k) != 32 {
			return fmt.Errorf("release key %q is not 32 bytes", id)
		}
	}
	for id, k := range c.EncKeys {
		if len(k) != 32 {
			return fmt.Errorf("encryption key %q is not 32 bytes", id)
		}
	}
	return nil
}
