package durable

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

const reserveSize = 4 << 20
const minFree = 1 << 20

var reserveMu sync.Mutex
var depleted atomic.Bool

// ReserveAvailable gates new requests after the last-resort allocation was consumed.
func ReserveAvailable() bool { return !depleted.Load() }

// EnsureReserve creates a fully written reserve shared by all three journals.
// The background storage sampler owns replenishment, never the request path.
func EnsureReserve(root string, free *uint64) error {
	reserveMu.Lock()
	defer reserveMu.Unlock()
	path := filepath.Join(root, ".wal-reserve")
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info != nil && !info.Mode().IsRegular() {
		return errors.New("invalid compensation reserve")
	}
	ready := info != nil && info.Size() == reserveSize
	required := uint64(minFree)
	if !ready {
		required += reserveSize
	}
	if free != nil && *free < required {
		return errors.New("insufficient compensation storage")
	}
	if !ready {
		tmp, err := os.CreateTemp(root, ".reserve-*.tmp")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		_, writeErr := tmp.Write(make([]byte, reserveSize))
		if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
			return err
		}
		if err := publish(tmp.Name(), path, root); err != nil {
			return err
		}
	}
	depleted.Store(false)
	return nil
}

func releaseReserve(root string, cause error) bool {
	if !isDiskFull(cause) {
		return false
	}
	reserveMu.Lock()
	defer reserveMu.Unlock()
	path := filepath.Join(root, ".wal-reserve")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != reserveSize {
		return false
	}
	if os.Remove(path) != nil {
		return false
	}
	depleted.Store(true)
	return true
}
