package appdeploy

import (
	"runtime"
	"strings"
	"testing"
)

func TestMinimalEnvKeepsPowerShellModuleCache(t *testing.T) {
	t.Setenv("PSModuleAnalysisCachePath", "cache-file")
	got := false
	for _, kv := range minimalEnv(t.TempDir()) {
		if k, v, _ := strings.Cut(kv, "="); strings.EqualFold(k, "PSModuleAnalysisCachePath") {
			got = v == "cache-file"
		}
	}
	if want := runtime.GOOS == "windows"; got != want {
		t.Errorf("PSModuleAnalysisCachePath kept: %v, want %v", got, want)
	}
}
