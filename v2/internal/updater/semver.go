package updater

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// versionPattern is semantic versioning without build metadata. It is also what
// keeps a version safe to use as a path segment.
var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$`)

type semver struct {
	nums [3]int
	pre  []string
}

func parseVersion(s string) (semver, error) {
	var v semver
	if !versionPattern.MatchString(s) {
		return v, fmt.Errorf("%q is not a version (MAJOR.MINOR.PATCH[-pre])", s)
	}
	core, pre, _ := strings.Cut(s, "-")
	for i, p := range strings.Split(core, ".") {
		v.nums[i], _ = strconv.Atoi(p)
	}
	if pre != "" {
		v.pre = strings.Split(pre, ".")
	}
	return v, nil
}

// compareVersions returns -1, 0 or 1 by semantic versioning precedence.
func compareVersions(a, b string) (int, error) {
	x, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	y, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := range x.nums {
		if c := cmpInt(x.nums[i], y.nums[i]); c != 0 {
			return c, nil
		}
	}
	switch {
	case len(x.pre) == 0 && len(y.pre) == 0:
		return 0, nil
	case len(x.pre) == 0:
		return 1, nil
	case len(y.pre) == 0:
		return -1, nil
	}
	for i := 0; i < len(x.pre) && i < len(y.pre); i++ {
		if c := cmpIdent(x.pre[i], y.pre[i]); c != 0 {
			return c, nil
		}
	}
	return cmpInt(len(x.pre), len(y.pre)), nil
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func cmpIdent(a, b string) int {
	// Compared as text, so that a number of any length keeps its order.
	switch an, bn := isNumber(a), isNumber(b); {
	case an && bn:
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		if c := cmpInt(len(a), len(b)); c != 0 {
			return c
		}
	case an:
		return -1 // numeric identifiers sort before alphanumeric ones
	case bn:
		return 1
	}
	return strings.Compare(a, b)
}

func isNumber(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
