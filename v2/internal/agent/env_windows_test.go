package agent

import (
	"strings"
	"testing"
)

func TestChildEnvKeepsPowerShellModuleCache(t *testing.T) {
	cache := func() string {
		for _, kv := range ChildEnv(`C:\jobs\x`, nil) {
			if v, ok := strings.CutPrefix(kv, "PSModuleAnalysisCachePath="); ok {
				return v
			}
		}
		return ""
	}
	t.Setenv("LOCALAPPDATA", `C:\Users\svc\AppData\Local`)
	t.Setenv("PSModuleAnalysisCachePath", `C:\cache\ModuleAnalysisCache`)
	if got := cache(); got != `C:\cache\ModuleAnalysisCache` {
		t.Errorf("the host's cache path is not kept: %q", got)
	}
	t.Setenv("PSModuleAnalysisCachePath", "")
	if got := cache(); got != `C:\Users\svc\AppData\Local\Microsoft\Windows\PowerShell\ModuleAnalysisCache` {
		t.Errorf("not the account's own cache: %q", got)
	}
}
