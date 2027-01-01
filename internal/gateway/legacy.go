package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/durable"
)

// replayLegacy runs with the compensation directory locked, before serving traffic.
// A failed file stays in place for restart. Each consumer uses the original receipts.
func (s *Server) replayLegacy(ctx context.Context, dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".event") {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return errors.New("legacy event must be a regular file")
		}
		path := filepath.Join(dir, entry.Name())
		if err := s.replayLegacyFile(ctx, path); err != nil {
			return fmt.Errorf("legacy compensation %q: %w", entry.Name(), err)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := durable.SyncDirectory(dir); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) replayLegacyFile(ctx context.Context, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	envelope := struct {
		ID, Nonce, Ciphertext string
		Version               int
	}{Version: 1}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return err
	}
	if envelope.Version < 1 || envelope.Version > 2 || envelope.ID == "" || !strings.HasSuffix(filepath.Base(path), "-"+envelope.ID+".event") {
		return errors.New("unsupported compensation format or mismatched filename")
	}
	plaintext, err := s.vault.Open(envelope.Ciphertext, envelope.Nonce, envelope.ID)
	if err != nil {
		return err
	}
	payload := json.RawMessage(plaintext)
	var event struct{ ID, Kind string }
	if err := json.Unmarshal(payload, &event); err != nil || event.ID != envelope.ID {
		return errors.New("invalid compensation payload")
	}
	switch event.Kind {
	case "request":
		return s.usage.ReplayLegacy(ctx, payload)
	case "audit":
		return s.admin.ReplayLegacy(ctx, payload)
	case "outcome":
		return s.keyPolicy.ReplayLegacy(ctx, payload)
	default:
		return errors.New("unknown compensation event kind")
	}
}
