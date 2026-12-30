package safearc

import (
	"errors"
	"os"
	"runtime"
	"testing"
)

var windowsBad = []string{"a/file.txt:stream", "CON", "nul.txt", "Com1.log", "lpt9", "aux .h", "dir /x", "trail.", "a/.. /x", "what?", "a<b"}

func TestBadWindowsName(t *testing.T) {
	for _, n := range []string{"file.txt:stream", "CON", "nul.txt", "Com1.log", "lpt9", "aux .h", "dir ", "trail.", ".. ", "what?", "a<b", "com¹"} {
		if !badWindowsName(n) {
			t.Errorf("%q accepted", n)
		}
	}
	for _, n := range []string{"", ".", "console", "com", "com10", "lpt.txt", "nulls", ".hidden", "a b", "PROGRA~1"} {
		if badWindowsName(n) {
			t.Errorf("%q refused", n)
		}
	}
}

// On Windows such a name is refused when an archive is unpacked; elsewhere it
// is an ordinary name.
func TestArchiveNamesOnThisSystem(t *testing.T) {
	for _, n := range windowsBad {
		dest := t.TempDir()
		err := Extract(tarOf(t, n), TarGz, dest, Options{})
		if runtime.GOOS != "windows" {
			continue
		}
		entries, _ := os.ReadDir(dest)
		if !errors.Is(err, ErrUnsafe) {
			t.Errorf("%q: err = %v, %d entries made", n, err, len(entries))
		}
	}
}
