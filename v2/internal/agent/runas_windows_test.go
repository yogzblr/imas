package agent

import (
	"errors"
	"testing"
)

// run_as is not supported on Windows: every name is refused, and there is no
// switch to make.
func TestRunAsRefusedOnWindows(t *testing.T) {
	for _, n := range []string{"no-such-user-imas", "Guest", "SYSTEM", ""} {
		sw, err := resolveUser(n)
		var ee *ExecError
		if sw != nil || !errors.As(err, &ee) || ee.Reason != ReasonUserSwitchFailed {
			t.Errorf("%q: %v %v", n, sw, err)
		}
	}
}
