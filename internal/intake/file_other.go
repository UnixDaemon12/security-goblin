//go:build !unix

package intake

import (
	"errors"
	"os"
)

// File tailing needs O_NOFOLLOW and inode numbers; it is refused elsewhere.
const tailSupported = false

func openNoFollow(string) (*os.File, error) { return nil, errors.ErrUnsupported }

func fileIno(os.FileInfo) (uint64, bool) { return 0, false }
