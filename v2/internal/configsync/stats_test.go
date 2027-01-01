package configsync

import (
	"encoding/json"
	"testing"

	"github.com/yogzblr/imas/v2/internal/settings"
)

// The request carries agent_stats in full, with last_exit null before the
// first restart and the reason after it.
func TestRequestCarriesTheFullSelfReport(t *testing.T) {
	e := newEnv(t)
	crash := "crash"
	stats := settings.AgentStats{UptimeS: 5, Restarts: 0, RSSBytes: 1234, Handles: 7}
	e.cfg.Stats = func() settings.AgentStats { return stats }
	s := e.syncer()

	body, _ := json.Marshal(s.request(t.Context()))
	var m struct {
		AgentStats map[string]any `json:"agent_stats"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"uptime_s", "restarts", "last_exit", "rss_bytes", "handles"} {
		if _, ok := m.AgentStats[k]; !ok {
			t.Errorf("%s missing from %s", k, body)
		}
	}
	if m.AgentStats["last_exit"] != nil {
		t.Errorf("last_exit %v, want null", m.AgentStats["last_exit"])
	}

	stats.Restarts, stats.LastExit = 3, &crash
	stats.LimitsNotApplied = []string{"job_memory"}
	body, _ = json.Marshal(s.request(t.Context()))
	_ = json.Unmarshal(body, &m)
	if m.AgentStats["last_exit"] != "crash" || m.AgentStats["restarts"] != float64(3) {
		t.Errorf("%s", body)
	}
	if got, _ := m.AgentStats["limits_not_applied"].([]any); len(got) != 1 {
		t.Errorf("limits_not_applied: %s", body)
	}
}
