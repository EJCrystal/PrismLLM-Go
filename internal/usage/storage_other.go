//go:build !linux && !darwin && !freebsd

package usage

func diskFree(string) *uint64 { return nil }
