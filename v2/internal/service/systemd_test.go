//go:build linux

package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fake struct {
	calls  []string
	active bool
}

func (f *fake) run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "start":
		f.active = true
	case "stop":
		f.active = false
	case "is-active":
		if f.active {
			return []byte("active\n"), nil
		}
		return []byte("inactive\n"), errExit
	}
	return nil, nil
}

type exitErr struct{}

func (exitErr) Error() string { return "exit status 3" }

var errExit = exitErr{}

func TestSystemdLifecycle(t *testing.T) {
	dir := t.TempDir()
	f := &fake{}
	c := newSystemd(dir, f.run)
	ctx := context.Background()
	spec := Spec{Name: "imas-test", Description: "d", Executable: "/opt/imas/agent", Args: []string{"serve", "-config", "/etc/imas/a b.json"}}

	if st, _ := c.Status(ctx, "imas-test"); st != NotInstalled {
		t.Fatal(st)
	}
	if err := c.Install(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if err := c.Install(ctx, spec); err == nil {
		t.Fatal("installed twice")
	}
	data, _ := os.ReadFile(filepath.Join(dir, "imas-test.service"))
	if !strings.Contains(string(data), `ExecStart="/opt/imas/agent" "serve" "-config" "/etc/imas/a b.json"`) {
		t.Fatalf("%s", data)
	}
	if st, _ := c.Status(ctx, "imas-test"); st != Stopped {
		t.Fatal(st)
	}
	if err := c.Start(ctx, "imas-test"); err != nil {
		t.Fatal(err)
	}
	if st, _ := c.Status(ctx, "imas-test"); st != Running {
		t.Fatal(st)
	}
	if err := c.Uninstall(ctx, "imas-test"); err != nil { // stops first
		t.Fatal(err)
	}
	if st, _ := c.Status(ctx, "imas-test"); st != NotInstalled {
		t.Fatal(st)
	}
	want := "daemon-reload,enable imas-test.service,is-active imas-test.service,start imas-test.service,is-active imas-test.service,is-active imas-test.service,stop imas-test.service,disable imas-test.service,daemon-reload"
	if got := strings.Join(f.calls, ","); got != want {
		t.Fatalf("calls:\n%s\nwant:\n%s", got, want)
	}
}

func TestSystemdRefusesBadInput(t *testing.T) {
	c := newSystemd(t.TempDir(), (&fake{}).run)
	ctx := context.Background()
	for _, spec := range []Spec{
		{Name: "../evil", Executable: "/bin/x"},
		{Name: "a b", Executable: "/bin/x"},
		{Name: "ok", Executable: "relative/agent"},
	} {
		if err := c.Install(ctx, spec); err == nil {
			t.Errorf("%+v installed", spec)
		}
	}
	if err := c.Start(ctx, "a/b"); err == nil {
		t.Error("started a bad name")
	}
}

func TestQuote(t *testing.T) {
	if got := quote(`a "b" $c %d \e`); got != `"a \"b\" $$c %%d \\e"` {
		t.Fatal(got)
	}
}
