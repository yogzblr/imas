// Package notbuilt holds the error every stub returns, so that a seam nobody
// has filled in fails closed and says so.
package notbuilt

import (
	"errors"
	"fmt"
)

var Err = errors.New("not built")

// Error names the missing part.
func Error(what string) error { return fmt.Errorf("%s: %w", what, Err) }
