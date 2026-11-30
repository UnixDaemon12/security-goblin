package main

import (
	"os"
	"path/filepath"
	"strings"
)

// deniedTailRoots are trees a file source never reads, whatever the
// stored path says: kernel and device files hold no log lines, and some
// expose secrets such as a process's environment or memory.
var deniedTailRoots = []string{"/proc", "/sys", "/dev"}

// fileSourceRefusal says why path must not be tailed, or returns "" when
// it may be. It is checked when a tailer starts, so a source stored before
// the form refused such paths, or one written straight to the store, is
// still caught. protectedDirs are directories aegis keeps its own state in
// (the data directory); protectedFiles are files it keeps secrets in (the
// master key). Both the path as given and the path with its symlinks
// resolved are checked, and a protected file is also matched by identity,
// so a hard link to it is refused too.
func fileSourceRefusal(path string, protectedDirs, protectedFiles []string) string {
	forms := pathForms(path)
	for _, p := range forms {
		for _, root := range deniedTailRoots {
			if within(p, root) {
				return "the path is under " + root
			}
		}
		for _, d := range protectedDirs {
			for _, df := range pathForms(d) {
				if df != "/" && within(p, df) {
					return "the path is inside aegis's data directory"
				}
			}
		}
		for _, f := range protectedFiles {
			for _, ff := range pathForms(f) {
				if p == ff {
					return "the path is aegis's master key"
				}
			}
		}
	}
	if fi, err := os.Stat(path); err == nil {
		for _, f := range protectedFiles {
			if f == "" {
				continue
			}
			if ki, err := os.Stat(f); err == nil && os.SameFile(fi, ki) {
				return "the path is aegis's master key"
			}
		}
	}
	return ""
}

// pathForms returns the cleaned path and, when it differs, the same path
// with its symlinks resolved. An empty path has no forms.
func pathForms(p string) []string {
	if p == "" {
		return nil
	}
	out := []string{filepath.Clean(p)}
	if r, err := filepath.EvalSymlinks(p); err == nil && r != out[0] {
		out = append(out, r)
	}
	return out
}

// within reports whether p is dir or lies below it.
func within(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}
