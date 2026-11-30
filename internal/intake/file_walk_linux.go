//go:build linux

package intake

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxTrustedHops bounds how many trusted directory symlinks one open may
// follow (see openBeneath).
const maxTrustedHops = 8

// oPath is Linux's O_PATH, which syscall does not name on every
// architecture; its value is the same on all of them that Go supports.
// Directories on the way down are opened with it, which needs search
// permission only, so a directory the service may pass through but not
// list does not stop the open, just as it would not stop a plain open of
// the full path.
const oPath = 0x200000

// openBeneath opens path read-only and non-blocking without following a
// symlink in any component, not only the last. It walks the path from "/"
// one component at a time with openat(O_NOFOLLOW), so a directory swapped
// for a symlink between checks cannot redirect the open.
//
// A directory symlink is followed only when every directory above it,
// including the one holding it, is owned by root and writable by root
// alone, because then no other account could have planted or swapped it
// (/var/run -> /run is the usual case). Every other symlink gives ELOOP,
// as the final component always did.
func openBeneath(path string) (*os.File, error) {
	f, err := walkOpen(path, path, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return f, nil
}

func walkOpen(path, name string, hops int) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, syscall.EINVAL
	}
	parts := strings.Split(path[1:], "/")
	dir, err := openatRetry(-1, "/", oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	trusted := rootOnly(dir)
	for i, part := range parts {
		last := i == len(parts)-1
		flags := syscall.O_NOFOLLOW | syscall.O_CLOEXEC
		if last {
			flags |= syscall.O_RDONLY | syscall.O_NONBLOCK
		} else {
			flags |= oPath | syscall.O_DIRECTORY
		}
		fd, err := openatRetry(dir, part, flags)
		syscall.Close(dir)
		if err != nil {
			// O_DIRECTORY|O_NOFOLLOW on a symlink gives ENOTDIR (or ELOOP).
			if !last && (errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP)) {
				prefix := "/" + strings.Join(parts[:i+1], "/")
				if fi, lerr := os.Lstat(prefix); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
					// Every directory down to here is writable by root
					// alone when trusted, so the link cannot change under
					// us and resolving it by name is safe.
					if !trusted || hops >= maxTrustedHops {
						return nil, syscall.ELOOP
					}
					resolved, rerr := filepath.EvalSymlinks(prefix)
					if rerr != nil {
						return nil, rerr
					}
					return walkOpen(filepath.Join(append([]string{resolved}, parts[i+1:]...)...), name, hops+1)
				}
			}
			return nil, err
		}
		if last {
			return os.NewFile(uintptr(fd), name), nil
		}
		dir = fd
		trusted = trusted && rootOnly(dir)
	}
	return nil, syscall.EINVAL // not reached: parts is never empty
}

// openatRetry opens name relative to dirfd (or as an absolute path when
// dirfd is -1), retrying on EINTR.
func openatRetry(dirfd int, name string, flags int) (int, error) {
	for {
		var fd int
		var err error
		if dirfd < 0 {
			fd, err = syscall.Open(name, flags, 0)
		} else {
			fd, err = syscall.Openat(dirfd, name, flags, 0)
		}
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

// rootOnly reports whether the directory open at fd is owned by root and
// writable by no one else.
func rootOnly(fd int) bool {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false
	}
	return st.Uid == 0 && st.Mode&0o022 == 0
}
