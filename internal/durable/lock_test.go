//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd || windows

package durable

import (
	"path/filepath"
	"testing"
)

func TestLockDirectoryExclusiveUntilClose(t *testing.T) {
	dir := t.TempDir()
	file, err := LockDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	if second, err := LockDirectory(dir); err == nil {
		second.Close()
		t.Fatal("compensation directory allowed a second writer")
	}
	independent, err := LockDirectory(filepath.Join(dir, "independent"))
	if err != nil {
		t.Fatal(err)
	}
	independent.Close()
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := LockDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
}
