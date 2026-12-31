package durable

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
)

// Directory is the root shared by the compensation journals.
func Directory() string {
	return config.String("DURABLE_WRITE_DIRECTORY", "./data/compensation")
}

// LockDirectory excludes another gateway process until the returned file is closed.
// Keep the lock file in place so each process opens the same inode.
func LockDirectory(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("compensation root must be a directory")
	}
	path := filepath.Join(dir, ".lock")
	info, err = os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("compensation lock must be a regular file")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(file); err != nil {
		file.Close()
		return nil, fmt.Errorf("acquire compensation directory lock for %q: %w", dir, err)
	}
	return file, nil
}
