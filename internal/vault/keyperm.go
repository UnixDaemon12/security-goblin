package vault

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// The master key file must be readable by nobody but the user that runs
// Security Goblin (or root): no group or other permission bits, owned by
// that user or by root. The only grant accepted beyond the owner is a POSIX
// access ACL entry for the running user itself, which is how systemd hands a
// LoadCredential= file owned by root to a service user (the group bits of
// such a file show the ACL mask, not a group's access). This is a safety
// guarantee, not a setting.

// keyFix is the remedy every refusal names.
const keyFix = "run chmod 0400 on it, owned by the user that runs Security Goblin or by root"

// errACLRead is returned when the access ACL of a key file with group
// bits cannot be read or parsed; the file is then refused.
var errACLRead = errors.New("cannot read the file's access ACL")

// keyFileAccess checks the opened key file f (info is its fstat). euid is
// the running user.
func keyFileAccess(path string, f *os.File, info fs.FileInfo, euid uint32) error {
	uid, ok := fileUID(info)
	if !ok {
		return fmt.Errorf("the master key file %s: its owner cannot be checked", path)
	}
	return keyAccess(path, info.Mode().Perm(), uid, euid, func() (bool, error) { return aclGroupOpen(f, euid) })
}

// keyAccess decides from the permission bits, the owner and, only when
// group bits are set, groupOpen (whether the file's access ACL grants
// anyone other than the owner and euid).
func keyAccess(path string, perm fs.FileMode, uid, euid uint32, groupOpen func() (bool, error)) error {
	if perm&0o007 != 0 {
		return fmt.Errorf("the master key file %s is open to other users (mode %04o); %s", path, perm, keyFix)
	}
	if perm&0o070 != 0 {
		open, err := groupOpen()
		if err != nil {
			return fmt.Errorf("the master key file %s is open to its group (mode %04o) and its ACL cannot be checked; %s", path, perm, keyFix)
		}
		if open {
			return fmt.Errorf("the master key file %s is open to its group (mode %04o); %s", path, perm, keyFix)
		}
	}
	if uid != euid && uid != 0 {
		return fmt.Errorf("the master key file %s is owned by uid %d, not by the user that runs Security Goblin (uid %d) or root; run chown %d on it, then chmod 0400", path, uid, euid, euid)
	}
	return nil
}

func fileUID(info fs.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return st.Uid, true
}

// POSIX access ACL as Linux stores it in the system.posix_acl_access
// extended attribute: a little-endian version (2), then 8-byte entries of
// tag (u16), permissions (u16) and id (u32).
const (
	aclVersion  = 2
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclOther    = 0x20
	aclMaxBytes = 4 + 8*512
)

// parseACLGroupOpen reports whether the ACL b grants any permission to
// someone other than the owner and euid: the owning group, a named group,
// a named user other than euid, or other. The mask is ignored (stricter).
// A malformed ACL or an unknown tag is an error, so the file is refused.
func parseACLGroupOpen(b []byte, euid uint32) (bool, error) {
	if len(b) < 4 || len(b) > aclMaxBytes || (len(b)-4)%8 != 0 || binary.LittleEndian.Uint32(b) != aclVersion {
		return false, errACLRead
	}
	open := false
	for e := b[4:]; len(e) > 0; e = e[8:] {
		tag, perm, id := binary.LittleEndian.Uint16(e), binary.LittleEndian.Uint16(e[2:]), binary.LittleEndian.Uint32(e[4:])
		switch tag {
		case aclUserObj, aclMask:
		case aclUser:
			if perm&7 != 0 && id != euid {
				open = true
			}
		case aclGroupObj, aclGroup, aclOther:
			if perm&7 != 0 {
				open = true
			}
		default:
			return false, errACLRead
		}
	}
	return open, nil
}
