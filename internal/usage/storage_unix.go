//go:build linux || darwin || freebsd

package usage

import "golang.org/x/sys/unix"

func diskFree(path string) *uint64 {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return nil
	}
	bytes := uint64(stat.Bavail) * uint64(stat.Bsize)
	return &bytes
}
