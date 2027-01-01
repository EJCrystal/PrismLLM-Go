//go:build !linux && !darwin && !freebsd && !windows

package usage

func diskFree(string) *uint64 { return nil }
