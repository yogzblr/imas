package joblog

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/yogzblr/imas/v2/internal/secret"
)

func TestLogMasks(t *testing.T) {
	var m secret.Masker
	var b bytes.Buffer
	l := New(&b, "j-12345678", 1, &m)
	m.Add("s3cretvalue") // added after the logger is made, as during a job
	l.Log(Event{Scope: ScopeStep, Phase: Failed, Job: "deploy s3cretvalue", Err: errors.New("bad s3cretvalue")})
	if out := b.String(); strings.Contains(out, "s3cretvalue") || !strings.Contains(out, `"job_id":"j-12345678"`) {
		t.Fatal(out)
	}
	var none *Logger
	none.Log(Event{Phase: Started})
}
