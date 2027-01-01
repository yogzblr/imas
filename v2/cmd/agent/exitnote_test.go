package main

import (
	"testing"

	"github.com/yogzblr/imas/v2/internal/agentstats"
)

func TestExitNoteReason(t *testing.T) {
	env := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
	}
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"systemd 219 gives no verdict": {nil, agentstats.Undetectable},
		"oom kill":                     {map[string]string{"SERVICE_RESULT": "oom-kill"}, agentstats.Limit},
		"resources":                    {map[string]string{"SERVICE_RESULT": "resources"}, agentstats.Limit},
		"success":                      {map[string]string{"SERVICE_RESULT": "success"}, ""},
		"signal (232 to 242: an OOM kill looks like this)": {map[string]string{"SERVICE_RESULT": "signal"}, agentstats.Undetectable},
		"exit code": {map[string]string{"SERVICE_RESULT": "exit-code"}, ""},
	} {
		if got := exitNoteReason(env(tc.env)); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
