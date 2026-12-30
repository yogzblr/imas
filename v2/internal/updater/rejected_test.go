package updater

import (
	"strings"
	"testing"
	"time"
)

// A release that was rolled back is not applied again; a higher one is.
func TestRolledBackReleaseIsNotAppliedAgain(t *testing.T) {
	e := newEnv(t)
	rec := e.record(e.manifest(e.publish("1.1.0")))
	e.u.HealthTimeout = 600 * time.Millisecond
	e.svc.mute = true
	if _, err := e.apply(rec); err == nil {
		t.Fatal("applied a silent agent")
	}
	e.svc.reset()
	if _, err := e.apply(rec); err == nil || !strings.Contains(err.Error(), "rolled back before") {
		t.Errorf("replay: %v", err)
	}
	if calls := e.svc.calls(); len(calls) != 0 {
		t.Errorf("the replay touched the service: %v", calls)
	}
	e.u.HealthTimeout = 5 * time.Second
	if _, err := e.apply(e.record(e.manifest(e.publish("1.2.0")))); err != nil || e.installed() != "1.2.0" {
		t.Errorf("a higher version: %v, installed %s", err, e.installed())
	}
}
