package registry

import (
	"context"
	"strings"
	"testing"
)

type args struct {
	Hosts  []string `json:"hosts"`
	Become *struct {
		User string `json:"user"`
	} `json:"become"`
	Upload []struct {
		Src string `json:"src"`
	} `json:"upload"`
}

type fake struct{}

func (fake) Check(map[string]any) error                               { return nil }
func (fake) Run(context.Context, Env, map[string]any) (Output, error) { return Output{}, nil }

func TestGetNeedsAllowlist(t *testing.T) {
	Register("test-fake", fake{})
	if _, err := Get("test-fake", nil); err == nil {
		t.Fatal("not allowed, but returned")
	}
	if _, err := Get("test-none", []string{"test-none"}); err == nil {
		t.Fatal("unknown, but returned")
	}
	if _, err := Get("test-fake", []string{"test-fake"}); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeRefusesUnknown(t *testing.T) {
	for _, with := range []map[string]any{
		{"host": "a"},
		{"Hosts": []any{"a"}},
		{"become": map[string]any{"usr": "x"}},
		{"upload": []any{map[string]any{"dst": "x"}}},
	} {
		var a args
		if err := Decode(with, &a); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%v: %v", with, err)
		}
	}
	var a args
	if err := Decode(map[string]any{"hosts": []any{"a"}, "become": map[string]any{"user": "root"}}, &a); err != nil || a.Become.User != "root" {
		t.Fatal(a, err)
	}
	if err := Decode(map[string]any{"hosts": "s3cret"}, &a); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatal(err)
	}
}
