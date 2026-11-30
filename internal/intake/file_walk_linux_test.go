//go:build linux

package intake

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOpenBeneathRefusesParentSymlink(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(real, "app.log")
	if err := os.WriteFile(file, []byte("line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := openNoFollow(file)
	if err != nil {
		t.Fatalf("a plain path was refused: %v", err)
	}
	if f.Name() != file {
		t.Errorf("Name() = %q, want %q", f.Name(), file)
	}
	f.Close()

	// A symlinked directory in a directory other accounts could write
	// (the test's temp dir) is refused.
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if f, err := openNoFollow(filepath.Join(link, "app.log")); err == nil {
		f.Close()
		t.Fatal("a path through a symlinked parent was opened")
	} else if !errors.Is(err, syscall.ELOOP) {
		t.Errorf("got %v, want ELOOP", err)
	}

	// The last component is still never followed.
	flink := filepath.Join(real, "flink")
	if err := os.Symlink(file, flink); err != nil {
		t.Fatal(err)
	}
	if f, err := openNoFollow(flink); err == nil {
		f.Close()
		t.Fatal("a symlinked file was opened")
	}
}

func TestOpenBeneathFollowsRootOwnedSymlink(t *testing.T) {
	// /proc/self is a symlink in /proc, which is owned by root and
	// writable by no one, so it is trusted.
	var st syscall.Stat_t
	if err := syscall.Stat("/proc", &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		t.Skip("/proc is not owned by root here")
	}
	f, err := openNoFollow("/proc/self/status")
	if err != nil {
		t.Fatalf("a path through a root-owned symlink was refused: %v", err)
	}
	f.Close()
}

// A directory the service may search but not list (mode 0311 here, often
// 0711 on a home directory) must not stop it reading a file inside, as a
// plain open of the full path would not. Root ignores the mode, so this
// only means something as another user.
func TestOpenBeneathSearchOnlyParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any directory; run as another user")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "searchonly")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "app.log")
	if err := os.WriteFile(file, []byte("line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o311); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o755) })
	f, err := openBeneath(file)
	if err != nil {
		t.Fatalf("open under a search-only directory: %v", err)
	}
	f.Close()
}
