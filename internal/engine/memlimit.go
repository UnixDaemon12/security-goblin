package engine

import (
	"strconv"
	"strings"
)

// MemoryLimitPercent is the share of a container's memory limit that
// "aegis serve" gives the Go runtime as its soft memory limit when
// GOMEMLIMIT is not set, leaving room for SQLite's page cache, thread
// stacks and the rest of the process outside the Go heap.
const MemoryLimitPercent = 80

// cgroupUnlimited: cgroup v1 reports "no limit" as a huge page-aligned
// number (9223372036854771712 on 64-bit kernels).
const cgroupUnlimited = 1 << 62

// Cgroup memory limit files: v2 first, then v1.
var cgroupLimitFiles = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

// CgroupMemoryLimit reads this process's container memory limit through
// read (os.ReadFile in production) from the cgroup v2 file memory.max, then
// the cgroup v1 file memory.limit_in_bytes. ok is false when neither is
// readable or parseable, or the limit is "max" (unlimited).
func CgroupMemoryLimit(read func(string) ([]byte, error)) (limit int64, ok bool) {
	for _, f := range cgroupLimitFiles {
		b, err := read(f)
		if err != nil || len(b) > 64 {
			continue
		}
		v := strings.TrimSpace(string(b))
		if v == "max" {
			return 0, false
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			continue
		}
		if n >= cgroupUnlimited {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

// GoMemoryLimit is the Go soft memory limit for a container limit:
// MemoryLimitPercent of it.
func GoMemoryLimit(cgroupLimit int64) int64 {
	return cgroupLimit / 100 * MemoryLimitPercent
}
