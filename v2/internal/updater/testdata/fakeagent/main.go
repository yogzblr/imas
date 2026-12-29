// Command fakeagent stands in for the agent in the updater's tests. Its
// version is set at build time with -ldflags "-X main.version=1.2.3".
package main

import (
	"fmt"
	"os"
)

var version = "0.0.0"

func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "selftest":
		if os.Getenv("FAKEAGENT_SELFTEST_FAIL") != "" {
			fmt.Fprintln(os.Stderr, "selftest: failing on request")
			os.Exit(1)
		}
		fmt.Println("ok")
	default:
		os.Exit(2)
	}
}
