package hubschema

import (
	"fmt"
	"strings"
	"testing"
)

func TestAllSchemasCompile(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) < 20 {
		t.Fatalf("only %d schemas: %v", len(names), names)
	}
}

func TestExamples(t *testing.T) {
	h64 := strings.Repeat("a", 64)
	disks := func(n int) string {
		var d []string
		for i := 0; i < n; i++ {
			d = append(d, `{"mount":"/","total_bytes":1,"used_bytes":1}`)
		}
		return "[" + strings.Join(d, ",") + "]"
	}
	health := func(d string) string {
		return fmt.Sprintf(`{"type":"health.v1","version":1,"agent_id":"a1","ts":1,"facts_hash":%q,"facts":{"os":"linux"},`+
			`"host":{"uptime_s":1,"cpu_permille":1,"mem_used_bytes":1},"core":{"rss_bytes":1,"cpu_permille":1,"handles":1},"disks":%s,"signature":"AAAA"}`, h64, d)
	}
	cases := []struct {
		schema, doc string
		ok          bool
	}{
		{"config-hint", fmt.Sprintf(`{"hash":%q,"spread_s":30}`, h64), true},
		{"config-hint", `{"hash":"x","spread_s":30}`, false},
		{"config-hint", fmt.Sprintf(`{"hash":%q,"spread_s":30,"extra":1}`, h64), false},
		{"job-notification", `{"job_id":"j1"}`, true},
		{"job-notification", `{"job_id":"j1","attempt":1}`, false}, // the channel carries the job id only
		{"jobs-pending", `{"executor":[{"job_id":"j","attempt":1}],"control":[]}`, true},
		{"jobs-pending", `{"executor":[]}`, false},
		{"health-request", health(disks(16)), true},
		{"health-request", health(disks(17)), false},
		{"health-request", strings.Replace(health("[]"), `"uptime_s":1`, `"uptime_s":1.5`, 1), false}, // integers only
		{"health-request", strings.Replace(health("[]"), `"type":"health.v1",`, "", 1), false},        // no domain separator
		{"health-request", strings.Replace(health("[]"), "health.v1", "job-result", 1), false},
		{"enrol-result", `{"result":"refused","reason":"no"}`, true},
		{"enrol-result", `{"result":"refused"}`, false},
		{"enrol-result", `{"result":"decommissioned"}`, true},
		{"enrol-result", `{"result":"pending"}`, false},
		{"decommission-request", `{"agent_id":"a1","ts":1,"signature":"AAAA"}`, true},
		{"decommission-request", `{"agent_id":"a1","signature":"AAAA"}`, false},
		{"key-set", `{"version":1,"keys":[{"key_id":"k","public":"AAAA"}],"signed_by":"o","signature":"AAAA"}`, true},
		{"key-set", `{"version":0,"keys":[{"key_id":"k","public":"AAAA"}],"signed_by":"o","signature":"AAAA"}`, false},
		{"sync-response", fmt.Sprintf(`{"hash":%q,"server_time":"t","key_sets":{"job":{"version":2,"keys":[{"key_id":"k","public":"AAAA"}],"signed_by":"o","signature":"AAAA"}}}`, h64), true},
		{"sync-response", fmt.Sprintf(`{"hash":%q,"server_time":"t","manifests":[]}`, h64), false}, // manifests without files
		{"sync-response", fmt.Sprintf(`{"hash":%q,"server_time":"t"}`, h64), false},
		{"place-key", `{"collectors":["alloy"],"group_jwt":"aaaaaaaaaaaa","key_id":"k1"}`, true},
		{"place-key", `{"collectors":["nats"],"group_jwt":"aaaaaaaaaaaa","key_id":"k1"}`, false},
		{"error", `{"error":{"code":"not_found","message":"x"}}`, true},
		{"error", `{"error":{"code":"teapot","message":"x"}}`, false},
	}
	for i, c := range cases {
		err := Validate(c.schema, []byte(c.doc))
		if (err == nil) != c.ok {
			t.Errorf("case %d %s ok=%v: %v", i, c.schema, c.ok, err)
		}
	}
}
