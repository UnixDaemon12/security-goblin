//go:build !linux

package vault

import "os"

// aclGroupOpen: POSIX access ACLs are read on Linux only; elsewhere group
// bits always mean the owning group has access.
func aclGroupOpen(*os.File, uint32) (bool, error) { return true, nil }
