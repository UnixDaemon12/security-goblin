package web

import "testing"

func TestParseFilePathRefusesKernelTrees(t *testing.T) {
	for _, p := range []string{"/proc", "/proc/self/environ", "/proc/1/mem", "/sys/kernel/debug/x", "/dev", "/dev/mem"} {
		if _, ok := parseFilePath(p); ok {
			t.Errorf("parseFilePath(%q) was accepted", p)
		}
	}
	for _, p := range []string{"/var/log/auth.log", "/procedures/app.log", "/devlogs/x.log", "/system/app.log"} {
		if _, ok := parseFilePath(p); !ok {
			t.Errorf("parseFilePath(%q) was refused", p)
		}
	}
}
