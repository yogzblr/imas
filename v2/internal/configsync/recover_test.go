package configsync

import (
	"context"
	"testing"
)

// A crash after "applying" is recorded and before the live directory has moved
// must leave the live set, not put an older one back.
func TestRecoveryDoesNotRestoreAnOlderSet(t *testing.T) {
	e := newEnv(t)
	s := e.syncer()
	for n, content := range []string{"v1\n", "v2\n"} {
		e.srv.serve(e.set(int64(n+1), nil, []Source{src("fluent-bit", "010-a.conf", content, int64(n+1))}))
		if _, err := e.once(s); err != nil {
			t.Fatal(err)
		}
	}
	// The next apply stops right after begin() has recorded "applying".
	stop := func() error {
		cs := s.st.Collectors["fluent-bit"]
		cs.State = StateApplying
		s.st.Collectors["fluent-bit"] = cs
		if err := s.st.save(s.cfg.StateDir); err != nil {
			t.Fatal(err)
		}
		panic("crash")
	}
	func() {
		defer func() { recover() }()
		applyCollector(context.Background(), "fluent-bit", s.cfg.Collectors["fluent-bit"],
			[]SetFile{{Name: "010-a.conf", SHA256: ContentHash([]byte("v3\n")), Content: []byte("v3\n")}}, "h3", stop)
	}()
	s = e.syncer()
	if err := s.recoverAll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := readDir(t, e.fb)["010-a.conf"]; got != "v2\n" {
		t.Errorf("after recovery the directory holds %q, want v2", got)
	}
}
