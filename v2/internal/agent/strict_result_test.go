package agent

import (
	"bytes"
	"testing"

	"github.com/yogzblr/imas/v2/internal/envelope"
)

// A result with anything added to it is refused, though its signature still
// matches the fields.
func TestResultWithAddedKeysIsRefused(t *testing.T) {
	f := newFixture(t)
	out, err := f.run(f.record(t, `{"action":"shell","with":{"command":"exit 3"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := envelope.OpenResult(out, f.agentPub, f.resPriv); err != nil {
		t.Fatalf("the agent's own record: %v", err)
	}
	front := func(s string) []byte { return append([]byte("{"+s+","), out[1:]...) }
	for name, record := range map[string][]byte{
		"second status":  front(`"status":"succeeded"`),
		"other case":     front(`"Exit_Code":0`),
		"unknown key":    front(`"note":"x"`),
		"in sealed":      bytes.Replace(out, []byte(`"sealed":{`), []byte(`"sealed":{"note":1,`), 1),
		"trailing value": append(append([]byte{}, out...), "{}"...),
	} {
		if r, _, err := envelope.OpenResult(record, f.agentPub, f.resPriv); err == nil {
			t.Errorf("%s: accepted, status %s", name, r.Status)
		}
	}
}
