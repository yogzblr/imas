package secret

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	var m Masker
	m.Add("hunter2!", "ter2!abc", "", "  ", "line-one-secret\nline-two-secret")
	for in, want := range map[string]string{
		"pw=hunter2! end":     "pw=*** end",
		"hunter2!abc":         "***",
		"x hunter2!hunter2!":  "x ***",
		"got line-two-secret": "got ***",
		"nothing here":        "nothing here",
		"b64 " + base64.StdEncoding.EncodeToString([]byte("hunter2!")): "b64 ***",
		"q=hunter2%21": "q=***",
	} {
		if got := m.String(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
	err := m.Error(fmt.Errorf("dial: %w", errors.New("password hunter2! refused")))
	if strings.Contains(err.Error(), "hunter2") || errors.Unwrap(err) != nil {
		t.Fatal(err)
	}
	var none *Masker
	if none.String("x") != Mask {
		t.Fatal("a missing masker must hide everything")
	}
}
