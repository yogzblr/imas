package updater

import "testing"

// Numeric prerelease identifiers compare as numbers however long they are.
func TestVeryLongNumericPrerelease(t *testing.T) {
	for _, pair := range [][2]string{
		{"1.0.0-99999999999999999999", "1.0.0-100000000000000000000"},
		{"1.0.0-100000000000000000000", "1.0.0-100000000000000000001"},
		{"1.0.0-rc.9", "1.0.0-rc.99999999999999999999"},
		{"1.0.0-99999999999999999999", "1.0.0-alpha"},
	} {
		if c, err := compareVersions(pair[0], pair[1]); err != nil || c != -1 {
			t.Errorf("%v: %d %v", pair, c, err)
		}
		if c, _ := compareVersions(pair[1], pair[0]); c != 1 {
			t.Errorf("%v reversed: %d", pair, c)
		}
	}
}
