package durable

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
)

// TestReserveReleaseAndReplenishment exercises the storage gate across a
// simulated disk-full error without filling the host's filesystem.
func TestReserveReleaseAndReplenishment(t *testing.T) {
	original := depleted.Load()
	t.Cleanup(func() { depleted.Store(original) })
	depleted.Store(false)
	root := t.TempDir()
	path := filepath.Join(root, ".wal-reserve")
	free := uint64(reserveSize + minFree - 1)
	if err := EnsureReserve(root, &free); err == nil {
		t.Fatal("created a reserve without preserving the free-space floor")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed allocation left a reserve: %v", err)
	}
	free++
	if err := EnsureReserve(root, &free); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != reserveSize || !bytes.Equal(data, make([]byte, reserveSize)) {
		t.Fatalf("reserve was not fully written: size=%d, err=%v", len(data), err)
	}
	free = minFree
	if err := EnsureReserve(root, &free); err != nil {
		t.Fatalf("existing reserve required a second allocation: %v", err)
	}
	if releaseReserve(root, os.ErrPermission) || !ReserveAvailable() {
		t.Fatal("an unrelated error consumed the emergency reserve")
	}
	diskFull := error(syscall.ENOSPC)
	if runtime.GOOS == "windows" {
		diskFull = syscall.Errno(112) // ERROR_DISK_FULL.
	}
	if !releaseReserve(root, fmt.Errorf("journal write: %w", diskFull)) || ReserveAvailable() {
		t.Fatal("disk-full did not release the reserve and close admission")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("released reserve remains on disk: %v", err)
	}
	if releaseReserve(root, diskFull) {
		t.Fatal("the same reserve was released twice")
	}
	if err := EnsureReserve(root, &free); err == nil || ReserveAvailable() {
		t.Fatal("admission reopened before reserve replenishment could succeed")
	}
	free = reserveSize + minFree
	if err := EnsureReserve(root, &free); err != nil || !ReserveAvailable() {
		t.Fatalf("replenishment did not restore admission: %v", err)
	}
}

// TestReserveRepairsPartialFiles rejects a directory masquerading as the
// reserve and repairs an incomplete allocation through the atomic publish path.
func TestReserveRepairsPartialFiles(t *testing.T) {
	original := depleted.Load()
	t.Cleanup(func() { depleted.Store(original) })
	root := t.TempDir()
	path := filepath.Join(root, ".wal-reserve")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := EnsureReserve(root, nil); err == nil {
		t.Fatal("accepted a non-regular reserve")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureReserve(root, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != reserveSize {
		t.Fatalf("partial allocation was not replaced: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 {
		t.Fatalf("reserve publish left temporary files: %v, %v", entries, err)
	}
}

// TestEncryptedJournalReplacement covers write-through replacement on Windows
// and ensures an acknowledged event can be read without retaining plaintext.
func TestEncryptedJournalReplacement(t *testing.T) {
	vault, err := credential.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "journal")
	for _, value := range []string{"first private payload", "replacement private payload"} {
		event := struct{ Value string }{value}
		if err := Write(dir, "event.entry", "test-event", vault, event); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "event.entry"))
		if err != nil || bytes.Contains(raw, []byte(value)) {
			t.Fatalf("event was not stored encrypted: %v", err)
		}
		var actual struct{ Value string }
		if err := Read(dir, "event.entry", "test-event", vault, &actual); err != nil || actual != event {
			t.Fatalf("event could not be read after publication: %+v, %v", actual, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "event.entry" {
		t.Fatalf("event publish left temporary files: %v, %v", entries, err)
	}
}
