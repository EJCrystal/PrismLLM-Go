package admin

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/durable"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

const (
	auditJournalVersion = "admin-audit-v1"
	auditReplayBatch    = 64
	auditMemoryLimit    = 1024
	auditMemoryBytes    = 16 << 20
)

type auditJournal struct {
	dir   string
	vault *credential.Vault
	mu    sync.Mutex

	loaded, writable bool
	directorySynced  bool
	pending          map[string]*pendingAudit
	memoryCount      int
	memoryBytes      int
	cursor           string
}

type pendingAudit struct {
	createdAt time.Time
	memory    *auditEntry // A nil pointer means the event has been synced to disk.
	busy      bool
}

// AuditStorageStatus describes the audit outbox without exposing entries.
type AuditStorageStatus struct {
	Ready                bool
	Pending, Unpersisted int
	Oldest               time.Time
}

// EnableAuditJournal attaches the outbox before the service starts accepting requests.
func (s *Service) EnableAuditJournal(vault *credential.Vault) {
	s.audits = &auditJournal{
		dir: filepath.Join(durable.Directory(), auditJournalVersion), vault: vault,
		pending: make(map[string]*pendingAudit),
	}
	s.audits.refresh()
}

// AuditStorageReady reports whether the audit outbox can accept durable writes.
func (s *Service) AuditStorageReady() bool {
	j := s.audits
	if j == nil {
		return true
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.loaded && j.writable && j.memoryCount == 0
}

// AuditStorage returns the current audit outbox status.
func (s *Service) AuditStorage() AuditStorageStatus {
	j := s.audits
	if j == nil {
		return AuditStorageStatus{Ready: true}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	status := AuditStorageStatus{Ready: j.loaded && j.writable && j.memoryCount == 0, Pending: len(j.pending), Unpersisted: j.memoryCount}
	for _, entry := range j.pending {
		if status.Oldest.IsZero() || entry.createdAt.Before(status.Oldest) {
			status.Oldest = entry.createdAt
		}
	}
	return status
}

func (e auditEntry) filename() string {
	return fmt.Sprintf("%020d-%s.audit", e.CreatedAt, e.ID)
}

func (j *auditJournal) read(name string) (auditEntry, error) {
	var event auditEntry
	info, err := os.Lstat(filepath.Join(j.dir, name))
	if err != nil {
		return event, err
	}
	if !info.Mode().IsRegular() {
		return event, errors.New("invalid audit journal file")
	}
	if err := durable.Read(j.dir, name, auditJournalVersion+":"+name, j.vault, &event); err != nil {
		return event, err
	}
	if len(event.ID) != 36 || event.CreatedAt <= 0 || event.filename() != name || event.Action == "" || event.Status < 100 || event.Status > 599 {
		return event, errors.New("invalid audit journal event")
	}
	return event, nil
}

// refresh checks for files to recover before admitting new writes. Pending
// events accepted during an outage take precedence over unconfirmed files.
func (j *auditJournal) refresh() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.writable = false
	if err := j.ensureDirectory(); err != nil {
		return
	}
	if !j.loaded {
		entries, err := os.ReadDir(j.dir)
		if err != nil {
			return
		}
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasSuffix(name, ".audit") || j.pending[name] != nil {
				continue
			}
			event, err := j.read(name)
			if err != nil {
				log.Printf("load audit journal: %T", err)
				return
			}
			j.pending[name] = &pendingAudit{createdAt: time.UnixMilli(event.CreatedAt)}
		}
		j.loaded = true
	}
	j.writable = durable.Probe(j.dir) == nil
}

func (j *auditJournal) ensureDirectory() error {
	parent := filepath.Dir(j.dir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return err
	}
	err := os.Mkdir(j.dir, 0700)
	if err == nil {
		j.directorySynced = false
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(j.dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("audit journal must be a directory")
	}
	if j.directorySynced {
		return nil
	}
	// Sync the directory entry before accepting an event into a new journal.
	dir, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer dir.Close()
	err = dir.Sync()
	j.directorySynced = err == nil
	return err
}

func (j *auditJournal) write(name string, event auditEntry) error {
	if err := j.ensureDirectory(); err != nil {
		return err
	}
	return durable.Write(j.dir, name, auditJournalVersion+":"+name, j.vault, event)
}

func (s *Service) persistAudit(ctx context.Context, event auditEntry) error {
	j := s.audits
	if j == nil {
		return event.insert(ctx, s.db)
	}
	event.ID = store.NewID()
	name := event.filename()
	pending := &pendingAudit{createdAt: time.UnixMilli(event.CreatedAt), busy: true}
	j.mu.Lock()
	writeErr := j.write(name, event)
	if writeErr != nil {
		j.writable = false
		if j.memoryCount < auditMemoryLimit && j.memoryBytes+len(event.Details) <= auditMemoryBytes {
			pending.memory = &event
			j.memoryCount++
			j.memoryBytes += len(event.Details)
			j.pending[name] = pending
		}
	} else {
		j.pending[name] = pending
	}
	j.mu.Unlock()

	dbErr := event.insert(ctx, s.db)
	if err := j.complete(name, dbErr); err != nil {
		log.Printf("audit journal cleanup failed: %T", err)
	}
	// A synced event is safe even if PostgreSQL is offline.
	if writeErr != nil && dbErr != nil {
		return errors.Join(writeErr, dbErr)
	}
	return nil
}

func (j *auditJournal) complete(name string, dbErr error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	pending := j.pending[name]
	if pending != nil {
		pending.busy = false
	}
	if dbErr != nil {
		return nil
	}
	// The database may have confirmed a write after the file was renamed but
	// before its sync succeeded. Remove that file even for a memory-only event.
	if err := os.Remove(filepath.Join(j.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
		return err
	}
	if pending != nil && pending.memory != nil {
		j.memoryCount--
		j.memoryBytes -= len(pending.memory.Details)
	}
	delete(j.pending, name)
	return nil
}

// RunAuditJournal retries pending writes after recovery and flushes temporary
// in-memory events to disk before the gateway releases its directory lock.
func (s *Service) RunAuditJournal(ctx context.Context) {
	j := s.audits
	if j == nil {
		return
	}
	j.replay(ctx, s.db)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			j.refresh()
			j.flush(auditReplayBatch)
			j.replay(ctx, s.db)
		case <-ctx.Done():
			j.flush(auditMemoryLimit)
			return
		}
	}
}

func (j *auditJournal) flush(limit int) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for name, pending := range j.pending {
		if pending.busy || pending.memory == nil {
			continue
		}
		if err := j.write(name, *pending.memory); err != nil {
			j.writable = false
			return
		}
		j.memoryCount--
		j.memoryBytes -= len(pending.memory.Details)
		pending.memory = nil
		limit--
		if limit == 0 {
			return
		}
	}
}

func (j *auditJournal) replay(ctx context.Context, db auditExecer) {
	j.mu.Lock()
	var names []string
	for name, pending := range j.pending {
		if !pending.busy {
			names = append(names, name)
		}
	}
	cursor := j.cursor
	j.mu.Unlock()
	slices.Sort(names)
	start, exact := slices.BinarySearch(names, cursor)
	if exact {
		start++
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var firstErr error
	defer func() {
		if firstErr != nil {
			log.Printf("audit entry remains pending: %T", firstErr)
		}
	}()
	for i := range min(len(names), auditReplayBatch) {
		if ctx.Err() != nil {
			return
		}
		name := names[(start+i)%len(names)]
		j.mu.Lock()
		j.cursor = name
		pending := j.pending[name]
		if pending == nil || pending.busy {
			j.mu.Unlock()
			continue
		}
		pending.busy = true
		j.mu.Unlock()

		var event auditEntry
		var err error
		if pending.memory != nil {
			event = *pending.memory
		} else {
			event, err = j.read(name)
		}
		if err == nil {
			err = event.insert(ctx, db)
		}
		if err := errors.Join(err, j.complete(name, err)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
}
