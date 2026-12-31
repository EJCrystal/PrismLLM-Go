package durable

import (
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(f *os.File) error {
	// Open file description locks also conflict with the Kotlin gateway's
	// POSIX record lock, even when processes use different runtimes.
	lock := unix.Flock_t{Type: unix.F_WRLCK}
	return unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, &lock)
}
