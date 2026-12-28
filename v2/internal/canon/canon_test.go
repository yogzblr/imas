package canon

import "testing"

func TestMarshalSortsAndEscapes(t *testing.T) {
	got, err := Marshal(map[string]any{"b": []any{1, nil, true}, "a": "<x>\n\u2028\x01"})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":\"<x>\\n\u2028\\u0001\",\"b\":[1,null,true]}"
	if string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestParseRefuses(t *testing.T) {
	for _, in := range []string{`{"a":1,"a":2}`, `{"a":1.5}`, `{"a":1e3}`, `{} {}`, `[1]`, `{"a":9007199254740992}`} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
}
