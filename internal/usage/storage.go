package usage

import (
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type journalState struct {
	init     sync.Once
	ready    atomic.Bool
	snapshot atomic.Pointer[StorageStatus]
	memory   sync.Map // event ID -> usageEvent
	size     atomic.Int64
}

// Bound memory usage during a sustained database and disk outage.
const maxUnpersistedEvents = 1024

func (j *journalState) remember(event usageEvent, logPending bool, dropped *atomic.Uint64) {
	if j.size.Add(1) > maxUnpersistedEvents {
		j.size.Add(-1)
		if logPending {
			dropped.Add(1)
		}
		return
	}
	j.memory.Store(event.ID, event)
}

// StorageStatus describes the compensation journal without exposing work items.
type StorageStatus struct {
	Ready       bool
	Pending     int
	Unpersisted int
	Oldest      time.Time
	FreeBytes   *uint64
}

// StorageReady reports whether the compensation journal can accept writes.
func (s *Service) StorageReady() bool {
	s.journal.init.Do(s.refreshStorage)
	return s.journal.ready.Load()
}

// Storage reports the last disk sample plus events waiting for durable confirmation.
func (s *Service) Storage() StorageStatus {
	ready := s.StorageReady()
	var status StorageStatus
	if sample := s.journal.snapshot.Load(); sample != nil {
		status = *sample
	}
	status.Ready = ready
	s.journal.memory.Range(func(_, value any) bool {
		event := value.(usageEvent)
		status.Unpersisted++
		status.Pending++
		created := time.UnixMilli(event.Log.CreatedAt)
		if status.Oldest.IsZero() || created.Before(status.Oldest) {
			status.Oldest = created
		}
		return true
	})
	return status
}

func (s *Service) refreshStorage() {
	dir := journalDir()
	status, err := sampleStorage(dir)
	s.journal.ready.Store(err == nil)
	s.journal.snapshot.Store(&status)
}

func sampleStorage(dir string) (StorageStatus, error) {
	var status StorageStatus
	if err := os.MkdirAll(dir, 0700); err != nil {
		return status, err
	}
	status.FreeBytes = diskFree(dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return status, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".usage") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		status.Pending++
		if status.Oldest.IsZero() || info.ModTime().Before(status.Oldest) {
			status.Oldest = info.ModTime()
		}
	}
	probe, err := os.CreateTemp(dir, "probe-*.tmp")
	if err != nil {
		return status, err
	}
	_, writeErr := probe.Write([]byte{0})
	syncErr := probe.Sync()
	closeErr := probe.Close()
	removeErr := os.Remove(probe.Name())
	return status, errors.Join(writeErr, syncErr, closeErr, removeErr)
}

func (s *Service) journalEvent(e usageEvent) error {
	err := s.writeEvent(e)
	if err != nil {
		s.journal.ready.Store(false)
		if s.metrics != nil {
			s.metrics.SettlementFailed("durable_write")
		}
	}
	return err
}

func (s *Service) replayUnpersistedQuota(ctx context.Context, keyID string) error {
	var err error
	s.journal.memory.Range(func(_, value any) bool {
		event := value.(usageEvent)
		if event.involves(keyID) {
			_, err = s.apply(ctx, event, false)
		}
		return err == nil && ctx.Err() == nil
	})
	return errors.Join(err, ctx.Err())
}

func (s *Service) retryUnpersisted(ctx context.Context) {
	s.journal.memory.Range(func(key, value any) bool {
		if ctx.Err() != nil {
			return false
		}
		event := value.(usageEvent)
		journalErr := s.journalEvent(event)
		_, quotaErr, logErr := s.persist(ctx, event)
		if journalErr == nil || (quotaErr == nil && logErr == nil) {
			s.journal.memory.Delete(key)
			s.journal.size.Add(-1)
		} else if ctx.Err() == nil {
			log.Printf("usage retry pending: %T", errors.Join(quotaErr, logErr))
		}
		return true
	})
}
