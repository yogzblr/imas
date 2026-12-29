// Command updater replaces the agent binary from a signed release manifest.
// Stream G implements it (step 11).
package main

import (
	"fmt"
	"os"

	"github.com/yogzblr/imas/v2/internal/notbuilt"
)

func main() {
	fmt.Fprintln(os.Stderr, "updater:", notbuilt.Error("updates"))
	os.Exit(1)
}
