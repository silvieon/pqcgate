package uicore

import "os"

// keepOwner: a new file in the same folder inherits the folder's ACL.
func keepOwner(string, os.FileInfo) error { return nil }
