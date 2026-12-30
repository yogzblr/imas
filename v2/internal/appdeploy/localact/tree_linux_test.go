package localact

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yogzblr/imas/v2/internal/appdeploy/registry"
	"github.com/yogzblr/imas/v2/internal/secret"
)

// A step that times out takes its setsid child with it, though the child has
// left the step's process group.
func TestShellStepTimeoutKillsSetsidChild(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	env := registry.Env{ManifestDir: dir, Mask: &secret.Masker{}, Environ: []string{"PATH=/usr/bin:/bin"}}
	_, err := runShell(ctx, env, shellArgs{Command: fmt.Sprintf(
		`setsid sh -c 'echo $$ > %s; exec sleep 60' </dev/null >/dev/null 2>&1 & sleep 60`, pidFile)})
	if err == nil {
		t.Fatal("the step did not time out")
	}
	b, err := os.ReadFile(pidFile)
	pid, perr := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || perr != nil {
		t.Fatal(err, perr)
	}
	alive := func() bool {
		_, err := os.Stat("/proc/" + strconv.Itoa(pid))
		return err == nil && !isZombie(pid)
	}
	for i := 0; alive() && i < 100; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if alive() {
		t.Errorf("pid %d outlived the step", pid)
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	}
}
