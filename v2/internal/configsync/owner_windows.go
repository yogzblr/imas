package configsync

import "os"

// keepOwner does nothing on Windows: a new directory takes the access list its
// parent hands down.
func keepOwner(string, os.FileInfo) {}
