//go:build !windows

package durable

import (
	"errors"
	"os"
	"syscall"
)

// publish synchronizes the containing directory after the atomic rename.
func publish(from, to, dir string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	return SyncDirectory(dir)
}

// SyncDirectory persists directory entries on systems supporting directory fsync.
func SyncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func isDiskFull(err error) bool { return errors.Is(err, syscall.ENOSPC) }
