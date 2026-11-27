//go:build unix

package intake

import (
	"os"
	"syscall"
)

const tailSupported = true

// openNoFollow opens path read-only without following a final symlink and
// without blocking on a FIFO swapped in after the Lstat check.
func openNoFollow(path string) (*os.File, error) {
	return openBeneath(path)
}

func fileIno(fi os.FileInfo) (uint64, bool) {
	if fi == nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Ino), true
}
