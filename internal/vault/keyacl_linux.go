package vault

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

const aclAttr = "system.posix_acl_access"

// aclGroupOpen reads the open file's access ACL. With no ACL (or a file
// system without ACL support) the group bits are the owning group's own
// access, so the file is open to its group.
func aclGroupOpen(f *os.File, euid uint32) (bool, error) {
	name, err := syscall.BytePtrFromString(aclAttr)
	if err != nil {
		return false, errACLRead
	}
	buf := make([]byte, aclMaxBytes)
	rc, err := f.SyscallConn()
	if err != nil {
		return false, errACLRead
	}
	var n uintptr
	var errno syscall.Errno
	if err := rc.Control(func(fd uintptr) {
		n, _, errno = syscall.Syscall6(syscall.SYS_FGETXATTR, fd, uintptr(unsafe.Pointer(name)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	}); err != nil {
		return false, errACLRead
	}
	switch {
	case errno == 0:
		return parseACLGroupOpen(buf[:n], euid)
	case errors.Is(errno, syscall.ENODATA), errors.Is(errno, syscall.ENOTSUP), errors.Is(errno, syscall.EOPNOTSUPP):
		return true, nil
	default:
		return false, errACLRead
	}
}
