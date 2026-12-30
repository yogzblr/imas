package updater

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/health"
	"github.com/yogzblr/imas/v2/internal/service"
)

// watched is a service whose new agent reports health once and then does what
// then says, at the updater's next look.
type watched struct {
	*fakeService
	then    func(*watched)
	looks   int
	stopped func()
}

func (w *watched) Stop(ctx context.Context, name string) error {
	if w.stopped != nil {
		w.stopped()
	}
	return w.fakeService.Stop(ctx, name)
}

func (w *watched) Status(ctx context.Context, name string) (service.Status, error) {
	if w.watching() {
		if w.looks++; w.looks == 2 && w.then != nil {
			w.then(w)
		}
	}
	return w.fakeService.Status(ctx, name)
}

// watching reports whether the new agent has come up.
func (w *watched) watching() bool {
	r, err := health.Read(w.cfg.HealthFile)
	return err == nil && r.Version == "1.1.0" && w.status == service.Running
}

// An update is committed only if the new agent stays healthy for the period.
func TestApplyRollsBackAnAgentThatDoesNotStayHealthy(t *testing.T) {
	var offset time.Duration
	for name, then := range map[string]func(*watched){
		"dies": func(w *watched) { w.status = service.Stopped },
		"restarts": func(w *watched) {
			health.Write(w.cfg.HealthFile, health.Record{Version: "1.1.0", PID: 2, Time: time.Now().Add(time.Second)})
		},
		"goes silent": func(*watched) { offset = time.Hour },
	} {
		t.Run(name, func(t *testing.T) {
			offset = 0
			e := newEnv(t)
			c := e.publish("1.1.0")
			w := &watched{fakeService: e.svc}
			w.then = func(w *watched) { w.then = nil; then(w) }
			e.u.Svc, e.u.StablePeriod = w, 3*time.Second
			e.u.Now = func() time.Time { return time.Now().Add(offset) }
			// The rollback is judged on the real clock again.
			w.stopped = func() { offset = 0 }
			res, err := e.apply(e.record(e.manifest(c)))
			if err == nil || res.Updated || !strings.Contains(err.Error(), "previous agent 1.0.0 is back") {
				t.Fatalf("updated=%v err=%v", res.Updated, err)
			}
			if e.installed() != "1.0.0" || e.svc.status != service.Running {
				t.Errorf("installed %s, service %s", e.installed(), e.svc.status)
			}
			if _, err := os.Stat(e.u.path("journal.json")); err == nil {
				t.Error("journal left")
			}
		})
	}
}

// An updater killed while it watches watches again, then commits or rolls back.
func TestInterruptedWatchIsResumed(t *testing.T) {
	for name, tc := range map[string]struct {
		broken bool
		want   string
	}{"healthy": {want: "1.1.0"}, "broken": {broken: true, want: "1.0.0"}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			c := e.publish("1.1.0")
			e.u.crashAt = phaseWatching
			func() {
				defer func() {
					if r := recover(); r != errCrash {
						t.Fatalf("recovered %v", r)
					}
				}()
				e.apply(e.record(e.manifest(c)))
			}()
			e.u.crashAt = ""
			e.u.HealthTimeout = time.Second
			// After a reboot the service is started again, or not.
			e.svc.status, e.svc.mute = service.Stopped, tc.broken
			os.Remove(e.u.Cfg.HealthFile)
			if err := e.u.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			if e.installed() != tc.want {
				t.Errorf("installed %s, want %s", e.installed(), tc.want)
			}
			if _, err := os.Stat(e.u.path("journal.json")); err == nil {
				t.Error("journal left")
			}
		})
	}
}
