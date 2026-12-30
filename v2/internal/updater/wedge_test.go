package updater

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/service"
)

// noHealth starts the service, and no agent ever reports.
type noHealth struct{ *fakeService }

func (s noHealth) Start(context.Context, string) error { s.status = service.Running; return nil }

// When neither the new nor the old agent reports health, the old file goes back
// and a later release can still be applied.
func TestUnhealthyRollbackDoesNotBlockLaterReleases(t *testing.T) {
	e := newEnv(t)
	e.u.Svc = noHealth{e.svc}
	e.u.HealthTimeout = 300 * time.Millisecond
	if _, err := e.apply(e.record(e.manifest(e.publish("1.1.0")))); err == nil {
		t.Fatal("applied a silent agent")
	}
	if e.installed() != "1.0.0" {
		t.Fatalf("installed %s", e.installed())
	}
	if _, err := os.Stat(e.u.path("journal.json")); err == nil {
		t.Error("journal left after the file was put back")
	}
	e.u.Svc, e.u.HealthTimeout = e.svc, 5*time.Second
	if _, err := e.apply(e.record(e.manifest(e.publish("1.2.0")))); err != nil || e.installed() != "1.2.0" {
		t.Errorf("the fixed release: %v, installed %s", err, e.installed())
	}
}
