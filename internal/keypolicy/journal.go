package keypolicy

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
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/durable"
)

const journalVersion = "key-outcome-v1"

var errWaitForReaders = errors.New("key outcome waiting for in-flight requests")

type outcomeEvent struct {
	ID, ChannelID, KeyID, RequestID string
	ObservedAt, Sequence            int64
	StateVersion, ConfigVersion     int64
	ProbeUntil                      *int64
	Signal                          outcomeSignal
	legacy                          bool // Kotlin payloads only carry the key state version.
}

func (e outcomeEvent) filename() string {
	return fmt.Sprintf("%020d-%s.outcome", e.Sequence, e.ID)
}

type pendingOutcome struct {
	outcomeEvent
	// Both flags are guarded by outcomeJournal.mu. Replay may read an event
	// only once its first disk write has returned.
	appended, persisted bool
}

type outcomeKey struct {
	jobs                               []*pendingOutcome
	readers                            int
	writer, replaying, databaseBlocked bool
	wait                               *outcomeWait
}

type outcomeWait struct {
	done   chan struct{}
	result string
}

func (k *outcomeKey) blockedWaitResult() string {
	if k.databaseBlocked {
		return "database_unavailable"
	}
	if slices.ContainsFunc(k.jobs, func(job *pendingOutcome) bool { return !job.Signal.success() }) {
		return "failure_pending"
	}
	return ""
}

// notify ends any active wait with the first definitive result, even if the
// queue changes again before the waiter resumes. The journal lock guards k.wait.
func (k *outcomeKey) notify() {
	if k.wait == nil {
		return
	}
	result := "confirmed"
	if len(k.jobs) != 0 {
		result = k.blockedWaitResult()
	}
	if result != "" {
		k.wait.result = result
		close(k.wait.done)
		k.wait = nil
	}
}

type outcomeJournal struct {
	dir              string
	vault            *credential.Vault
	wake             chan struct{}
	ioMu             sync.Mutex // sequence allocation, startup scan, filesystem writes
	sequence         int64
	mu               sync.Mutex
	loaded, writable bool
	keys             map[string]*outcomeKey
}

func newOutcomeJournal(vault *credential.Vault) *outcomeJournal {
	return &outcomeJournal{
		dir:   filepath.Join(durable.Directory(), journalVersion),
		vault: vault, wake: make(chan struct{}, 1), keys: make(map[string]*outcomeKey),
	}
}

func (j *outcomeJournal) key(id string) *outcomeKey {
	k := j.keys[id]
	if k == nil {
		k = &outcomeKey{}
		j.keys[id] = k
	}
	return k
}

func (j *outcomeJournal) prune(id string, k *outcomeKey) {
	if len(k.jobs) == 0 && k.readers == 0 && !k.writer && !k.replaying {
		delete(j.keys, id)
	}
}

func (j *outcomeJournal) signal() {
	select {
	case j.wake <- struct{}{}:
	default:
	}
}

func (j *outcomeJournal) refresh() {
	j.ioMu.Lock()
	defer j.ioMu.Unlock()
	// A readable but currently unwritable directory can still be replayed.
	if !j.loaded {
		if err := j.load(); err != nil {
			log.Printf("load key outcome journal: %T", err)
			return
		}
	}
	ready := durable.Probe(j.dir) == nil
	j.mu.Lock()
	j.writable = ready
	j.mu.Unlock()
}

// load is called under ioMu so startup replay and newly appended events
// share a single sequence. Merge any events accepted during a storage outage.
func (j *outcomeJournal) load() error {
	entries, err := os.ReadDir(j.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var loaded []*pendingOutcome
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".outcome") {
			continue
		}
		if !entry.Type().IsRegular() {
			return errors.New("invalid key outcome journal file")
		}
		var event outcomeEvent
		if err := durable.Read(j.dir, name, journalVersion+":"+name, j.vault, &event); err != nil {
			return err
		}
		if event.KeyID == "" || event.ChannelID == "" || event.Sequence <= 0 || event.filename() != name {
			return errors.New("invalid key outcome journal event")
		}
		loaded = append(loaded, &pendingOutcome{outcomeEvent: event, appended: true, persisted: true})
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, job := range loaded {
		j.sequence = max(j.sequence, job.Sequence)
		key := j.key(job.KeyID)
		if !slices.ContainsFunc(key.jobs, func(old *pendingOutcome) bool { return old.ID == job.ID }) {
			key.jobs = append(key.jobs, job)
		}
	}
	for _, k := range j.keys {
		slices.SortFunc(k.jobs, func(left, right *pendingOutcome) int { return strings.Compare(left.filename(), right.filename()) })
		k.notify()
	}
	j.loaded = true
	return nil
}

func (j *outcomeJournal) append(e outcomeEvent) error {
	j.ioMu.Lock()
	defer j.ioMu.Unlock()
	j.sequence = max(j.sequence+1, time.Now().UnixMilli())
	e.Sequence = j.sequence
	job := &pendingOutcome{outcomeEvent: e}
	j.mu.Lock()
	k := j.key(e.KeyID)
	earlierUnpersisted := len(k.jobs) > 0 && !k.jobs[len(k.jobs)-1].persisted
	k.jobs = append(k.jobs, job)
	k.notify()
	j.mu.Unlock()
	// The file sequence is also the restart order. An event cannot become
	// durable while an earlier outcome for the same key is only in memory.
	var err error
	if earlierUnpersisted {
		err = errors.New("earlier key outcome awaiting durable storage")
	} else {
		err = j.write(job)
	}
	j.mu.Lock()
	job.appended = true
	j.mu.Unlock()
	return err
}

func (j *outcomeJournal) write(job *pendingOutcome) error {
	name := job.filename()
	err := durable.Write(j.dir, name, journalVersion+":"+name, j.vault, job.outcomeEvent)
	j.mu.Lock()
	job.persisted = err == nil
	if err != nil {
		j.writable = false
	}
	j.mu.Unlock()
	return err
}

// flush makes all queued events durable after storage recovers, even if a
// database failure is still blocking the head of a particular key's queue.
func (j *outcomeJournal) flush() {
	j.ioMu.Lock()
	defer j.ioMu.Unlock()
	j.mu.Lock()
	var jobs []*pendingOutcome
	if j.loaded && j.writable {
		for _, k := range j.keys {
			for _, job := range k.jobs {
				if job.appended && !job.persisted {
					jobs = append(jobs, job)
				}
			}
		}
	}
	j.mu.Unlock()
	for _, job := range jobs {
		if err := j.write(job); err != nil {
			return
		}
	}
}

func (j *outcomeJournal) acquireReader(id string) func() {
	j.mu.Lock()
	defer j.mu.Unlock()
	k := j.key(id)
	if len(k.jobs) != 0 || k.writer || !j.loaded {
		j.prune(id, k)
		return nil
	}
	k.readers++
	return sync.OnceFunc(func() {
		j.mu.Lock()
		defer j.mu.Unlock()
		k.readers--
		j.prune(id, k)
		if k.readers == 0 && len(k.jobs) != 0 {
			j.signal()
		}
	})
}

func (j *outcomeJournal) tryWriter(id string) func() {
	j.mu.Lock()
	defer j.mu.Unlock()
	k := j.key(id)
	if k.readers != 0 || k.writer {
		return nil
	}
	k.writer = true
	return func() {
		j.mu.Lock()
		defer j.mu.Unlock()
		k.writer = false
		j.prune(id, k)
	}
}

func (s *Service) AcquireCandidate(keyID string) func() { return s.journal.acquireReader(keyID) }

// Pending indicates that a key has an observed outcome awaiting confirmation.
func (s *Service) Pending(keyID string) bool {
	j := s.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	k := j.keys[keyID]
	return !j.loaded || k != nil && len(k.jobs) != 0
}

// WaitForSuccess allows a sole candidate's successful outcomes to be confirmed
// within the budget. An empty result indicates no pending outcomes or cancellation.
func (s *Service) WaitForSuccess(ctx context.Context, keyID string, budget time.Duration) string {
	if ctx.Err() != nil {
		return ""
	}
	j := s.journal
	j.mu.Lock()
	k := j.keys[keyID]
	if k == nil || len(k.jobs) == 0 {
		j.mu.Unlock()
		return ""
	}
	if result := k.blockedWaitResult(); result != "" {
		j.mu.Unlock()
		return result
	}
	if budget <= 0 {
		j.mu.Unlock()
		return "timeout"
	}
	if k.wait == nil {
		k.wait = &outcomeWait{done: make(chan struct{})}
	}
	wait := k.wait
	j.mu.Unlock()

	timer := time.NewTimer(min(budget, 5*time.Second))
	defer timer.Stop()
	result := "timeout"
	select {
	case <-wait.done:
		result = wait.result
	case <-timer.C:
	case <-ctx.Done():
	}
	switch ctx.Err() {
	case context.Canceled:
		return ""
	case context.DeadlineExceeded:
		return "timeout"
	}
	return result
}

// StorageStatus describes pending database confirmations and file availability.
type StorageStatus struct {
	Ready                bool
	Pending, Unpersisted int
	Oldest               time.Time
}

func (s *Service) StorageReady() bool {
	j := s.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.loaded && j.writable
}

func (s *Service) Storage() StorageStatus {
	j := s.journal
	j.mu.Lock()
	defer j.mu.Unlock()
	status := StorageStatus{Ready: j.loaded && j.writable}
	for _, k := range j.keys {
		for _, job := range k.jobs {
			status.Pending++
			if !job.persisted {
				status.Unpersisted++
			}
			observed := time.UnixMilli(job.ObservedAt)
			if status.Oldest.IsZero() || observed.Before(status.Oldest) {
				status.Oldest = observed
			}
		}
	}
	return status
}

func (s *Service) Run(ctx context.Context) {
	j := s.journal
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		select {
		case <-ticker.C:
			j.refresh()
			j.flush()
		case <-j.wake:
		case <-ctx.Done():
			return
		}
		s.replayPending(ctx)
	}
}

func (s *Service) replayPending(ctx context.Context) {
	j := s.journal
	j.mu.Lock()
	var ids []string
	for id, k := range j.keys {
		if len(k.jobs) != 0 {
			ids = append(ids, id)
		}
	}
	j.mu.Unlock()
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if err := s.replayKey(ctx, id); err != nil && !errors.Is(err, errWaitForReaders) {
			log.Printf("key outcome remains pending: %T", err)
		}
	}
}

// replayKey excludes a second worker for the same key while allowing other
// keys to proceed. A failure or a reader-blocked update leaves the head intact.
func (s *Service) replayKey(ctx context.Context, id string) error {
	j := s.journal
	j.mu.Lock()
	k := j.keys[id]
	if !j.loaded || k == nil || k.replaying || len(k.jobs) == 0 {
		j.mu.Unlock()
		return nil
	}
	k.replaying = true
	j.mu.Unlock()
	defer func() {
		j.mu.Lock()
		defer j.mu.Unlock()
		k.replaying = false
		j.prune(id, k)
	}()

	for ctx.Err() == nil {
		j.mu.Lock()
		if len(k.jobs) == 0 || !k.jobs[0].appended {
			j.mu.Unlock()
			return nil
		}
		job := k.jobs[0]
		j.mu.Unlock()

		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.confirmOutcome(attempt, job.outcomeEvent)
		cancel()
		if err != nil {
			j.mu.Lock()
			// A hard database failure should wake success waiters immediately.
			k.databaseBlocked = databaseUnavailable(err)
			k.notify()
			j.mu.Unlock()
			return err
		}
		j.ioMu.Lock() // Prevent the retry writer from recreating an acknowledged file.
		err = os.Remove(filepath.Join(j.dir, job.filename()))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			j.ioMu.Unlock()
			return err
		}
		j.mu.Lock()
		k.jobs[0] = nil
		k.jobs = k.jobs[1:]
		k.databaseBlocked = false
		k.notify()
		j.mu.Unlock()
		j.ioMu.Unlock()
	}
	return ctx.Err()
}
