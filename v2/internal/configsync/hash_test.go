package configsync

import "testing"

const vectorContent = "[INPUT]\n    Name  cpu\n    Tag   linux-os.cpu\n    Interval_Sec  30\n\n[FILTER]\n    Name   modify\n    Match  linux-os.*\n    Add    category linux-os\n"

// Check 6: the three hash vectors of BUILD.md.
func TestSetHashVectors(t *testing.T) {
	sum := ContentHash([]byte(vectorContent))
	if want := "657690d644762a19ffc748498784870772db6f0848e846d31ac77e23da9e3933"; sum != want {
		t.Fatalf("content hash %s, want %s", sum, want)
	}
	name := "020-linux-os-cpu.conf"
	for collector, want := range map[string]string{
		"fluent-bit": "cb82eada1832da7ac0227a15e74992b0e7b531fe001c6e32263563e0ca3eb74c",
		"alloy":      "14998013fca1487368da5c6b628d5233b8455e35b736364f939a9cda67f115f7",
	} {
		if got := SetHash([]Entry{{collector, name, sum}}); got != want {
			t.Errorf("%s: set hash %s, want %s", collector, got, want)
		}
	}
	// An empty set hashes the empty text.
	if got, want := SetHash(nil), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"; got != want {
		t.Errorf("empty set: %s, want %s", got, want)
	}
}

// Lines sort byte-wise by "<collector>/<name>", whatever order they come in.
func TestSetHashOrder(t *testing.T) {
	a := Entry{"alloy", "010-a", ContentHash([]byte("a"))}
	b := Entry{"alloy", "010-a.b", ContentHash([]byte("b"))}
	c := Entry{"fluent-bit", "001-c", ContentHash([]byte("c"))}
	if SetHash([]Entry{c, b, a}) != SetHash([]Entry{a, b, c}) {
		t.Fatal("the hash depends on input order")
	}
	// "010-a" sorts before "010-a.b" by key, though "010-a " (key + space)
	// would sort before "010-a." too: the key decides.
	if SetHash([]Entry{a, b}) == SetHash([]Entry{b, a, {"alloy", "010-a", "00"}}) {
		t.Fatal("hash ignores content")
	}
}
