//go:build unix && !linux

package intake

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// openBeneath opens path read-only and non-blocking without following a
// symlink in its last component, and refuses the open when a directory
// symlink above it sits below a directory that an account other than root
// can write. This platform's syscall package has no openat, so the check
// walks the path with Lstat before the open: it stops a symlink planted in
// advance, but unlike the Linux version it is not race-free. A symlink
// such as /var -> /private/var on macOS is accepted, because "/" is
// owned and writable by root alone.
func openBeneath(path string) (*os.File, error) {
	if err := checkParents(path); err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func checkParents(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return syscall.EINVAL
	}
	for hops := 0; hops <= 8; hops++ {
		parts := strings.Split(path[1:], "/")
		cur := "/"
		trusted := rootOnlyPath(cur)
		restarted := false
		for i, part := range parts[:len(parts)-1] {
			next := filepath.Join(cur, part)
			fi, err := os.Lstat(next)
			if err != nil {
				return err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				if !trusted {
					return syscall.ELOOP
				}
				resolved, err := filepath.EvalSymlinks(next)
				if err != nil {
					return err
				}
				path = filepath.Join(append([]string{resolved}, parts[i+1:]...)...)
				restarted = true
				break
			}
			cur = next
			trusted = trusted && rootOnlyPath(cur)
		}
		if !restarted {
			return nil
		}
	}
	return syscall.ELOOP
}

func rootOnlyPath(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}
