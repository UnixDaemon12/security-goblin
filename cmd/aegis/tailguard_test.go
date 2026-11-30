package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileSourceRefusalKernelTrees(t *testing.T) {
	for _, p := range []string{"/proc/self/environ", "/sys/kernel/x", "/dev/mem", "/proc"} {
		if fileSourceRefusal(p, nil, nil) == "" {
			t.Errorf("%s was allowed", p)
		}
	}
	if why := fileSourceRefusal("/var/log/auth.log", nil, nil); why != "" {
		t.Errorf("/var/log/auth.log was refused: %s", why)
	}
}

func TestFileSourceRefusalDataDir(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	logs := filepath.Join(base, "logs")
	for _, d := range []string{data, logs} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	db := filepath.Join(data, "aegis.db")
	if err := os.WriteFile(db, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if fileSourceRefusal(db, []string{data}, nil) == "" {
		t.Error("a file in the data directory was allowed")
	}
	// A symlinked directory pointing into the data directory is caught.
	link := filepath.Join(logs, "sneaky")
	if err := os.Symlink(data, link); err != nil {
		t.Fatal(err)
	}
	if fileSourceRefusal(filepath.Join(link, "aegis.db"), []string{data}, nil) == "" {
		t.Error("a path through a symlink into the data directory was allowed")
	}
	ok := filepath.Join(logs, "app.log")
	if why := fileSourceRefusal(ok, []string{data}, nil); why != "" {
		t.Errorf("an ordinary log path was refused: %s", why)
	}
	// A data directory of "/" must not refuse everything.
	if why := fileSourceRefusal(ok, []string{"/"}, nil); why != "" {
		t.Errorf("a root data directory refused everything: %s", why)
	}
	// A path that merely shares a prefix is not inside.
	if why := fileSourceRefusal(data+"-old/x.log", []string{data}, nil); why != "" {
		t.Errorf("a sibling with a shared prefix was refused: %s", why)
	}
}

func TestFileSourceRefusalMasterKey(t *testing.T) {
	base := t.TempDir()
	key := filepath.Join(base, "aegis-master-key")
	if err := os.WriteFile(key, []byte("k"), 0o400); err != nil {
		t.Fatal(err)
	}
	if fileSourceRefusal(key, nil, []string{key}) == "" {
		t.Error("the master key path was allowed")
	}
	link := filepath.Join(base, "key-link")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}
	if fileSourceRefusal(link, nil, []string{key}) == "" {
		t.Error("a symlink to the master key was allowed")
	}
	hard := filepath.Join(base, "key-hard")
	if err := os.Link(key, hard); err != nil {
		t.Skipf("hard links not available: %v", err)
	}
	if fileSourceRefusal(hard, nil, []string{key}) == "" {
		t.Error("a hard link to the master key was allowed")
	}
	if why := fileSourceRefusal(filepath.Join(base, "app.log"), nil, []string{key}); why != "" {
		t.Errorf("an unrelated path was refused: %s", why)
	}
}
