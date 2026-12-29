package updater

import "testing"

func TestCompareVersions(t *testing.T) {
	order := []string{"0.0.0-dev", "0.0.1", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.2.0", "2.0.0", "10.0.0"}
	for i, a := range order {
		for j, b := range order {
			got, err := compareVersions(a, b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if err != nil || got != want {
				t.Errorf("compare(%s,%s)=%d,%v want %d", a, b, got, err, want)
			}
		}
	}
}

func TestBadVersions(t *testing.T) {
	for _, v := range []string{"", "1", "1.2", "1.2.3.4", "01.2.3", "v1.2.3", "1.2.3+build", "../1.2.3", "1.2.3/x", "1.2.3-", "1.2.3-a..b", "1.2.3\n", "1234567890.0.0"} {
		if _, err := parseVersion(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}
