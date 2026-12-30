package safearc

import "strings"

// badWindowsName reports whether Windows would not create exactly the file the
// name says: a device, a stream of another file, or a name it silently
// shortens. part is one element of a path.
func badWindowsName(part string) bool {
	if part == "" || part == "." {
		return false
	}
	if strings.ContainsAny(part, `<>:"|?*`) || strings.IndexFunc(part, func(r rune) bool { return r < 32 }) >= 0 {
		return true
	}
	// Trailing dots and spaces are dropped, so "a." and "a" are one file.
	if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
		return true
	}
	// A device name is a device with any extension.
	base, _, _ := strings.Cut(part, ".")
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return true
	}
	for _, port := range []string{"COM", "LPT"} {
		if n, ok := strings.CutPrefix(base, port); ok {
			return isPortDigit(n)
		}
	}
	return false
}

func isPortDigit(s string) bool {
	switch s {
	case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
		return true
	}
	return false
}
