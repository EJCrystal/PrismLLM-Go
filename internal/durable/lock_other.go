//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !windows

package durable

import (
	"errors"
	"os"
)

func lockFile(*os.File) error {
	return errors.New("compensation directory locking is unsupported on this platform")
}
