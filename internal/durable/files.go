// Package durable implements encrypted, atomic journal file writes.
package durable

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
)

// Write publishes a synced event and confirms the directory entry on disk.
func Write(dir, name, aad string, vault *credential.Vault, event any) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	sealed, nonce, err := vault.Seal(string(data), aad)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "event-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.WriteString(nonce + ":" + sealed)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func Read(dir, name, aad string, vault *credential.Vault, event any) error {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	nonce, body, _ := strings.Cut(string(data), ":")
	plain, err := vault.Open(body, nonce, aad)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(plain), event)
}

func Probe(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "probe-*.tmp")
	if err != nil {
		return err
	}
	_, writeErr := f.Write([]byte{0})
	syncErr := f.Sync()
	closeErr := f.Close()
	removeErr := os.Remove(f.Name())
	return errors.Join(writeErr, syncErr, closeErr, removeErr)
}

func syncDirectory(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
