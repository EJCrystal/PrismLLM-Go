package gateway

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	runtimemetrics "runtime/metrics"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/usage"
)

var processStarted = time.Now()

type readiness struct {
	code, description string
}

var (
	ready               = readiness{"READY", "ok"}
	shuttingDown        = readiness{"SHUTTING_DOWN", "shutting down"}
	storageUnavailable  = readiness{"STORAGE_UNAVAILABLE", "durable storage unavailable"}
	databaseUnavailable = readiness{"DATABASE_UNAVAILABLE", "database unavailable"}
)

func (s *Server) durableStorageReady() bool {
	return s.usage.StorageReady() && s.keyPolicy.StorageReady() && s.admin.AuditStorageReady()
}

func (s *Server) durableStorageStatus() usage.StorageStatus {
	status := s.usage.Storage()
	outcomes := s.keyPolicy.Storage()
	audits := s.admin.AuditStorage()
	status.Ready = status.Ready && outcomes.Ready && audits.Ready
	status.Pending += outcomes.Pending + audits.Pending
	status.Unpersisted += outcomes.Unpersisted + audits.Unpersisted
	if !outcomes.Oldest.IsZero() && (status.Oldest.IsZero() || outcomes.Oldest.Before(status.Oldest)) {
		status.Oldest = outcomes.Oldest
	}
	if !audits.Oldest.IsZero() && (status.Oldest.IsZero() || audits.Oldest.Before(status.Oldest)) {
		status.Oldest = audits.Oldest
	}
	return status
}

func (s *Server) checkReadiness(ctx context.Context) readiness {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	reachable := !s.stopping.Load() && s.db.PingContext(ctx) == nil
	storageReady := s.durableStorageReady()
	stopping := s.stopping.Load()
	dbReady := reachable && !stopping
	s.telemetry.SetDatabaseReady(dbReady)
	switch {
	case stopping:
		return shuttingDown
	case !storageReady:
		return storageUnavailable
	case !dbReady:
		return databaseUnavailable
	default:
		return ready
	}
}

// Logout must remain available while the compensation directory is unavailable.
func (s *Server) adminStorageGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if r.URL.Path != "/admin/api/logout" && !s.durableStorageReady() {
				w.Header().Set("Cache-Control", "no-store")
				httpapi.Fail(w, http.StatusServiceUnavailable, "durable_storage_unavailable", "持久补偿存储不可用，请检查磁盘")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func boolSample(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func (s *Server) healthReady(w http.ResponseWriter, r *http.Request) {
	state := s.checkReadiness(r.Context())
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if state != ready {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	fmt.Fprint(w, state.description)
}

func (s *Server) adminReadiness(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, http.StatusOK, fields{"status": s.checkReadiness(r.Context()).code})
}

func pendingAge(now, oldest time.Time) time.Duration {
	if oldest.IsZero() {
		return 0
	}
	return max(0, now.Sub(oldest))
}

func (s *Server) runtimeStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := time.Now()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	limit := []runtimemetrics.Sample{{Name: "/gc/gomemlimit:bytes"}}
	runtimemetrics.Read(limit)
	var heapMax *uint64
	if limit[0].Value.Kind() == runtimemetrics.KindUint64 {
		value := limit[0].Value.Uint64()
		if value < 1<<63-1 {
			heapMax = &value
		}
	}
	db := s.db.Stats()
	storage := s.durableStorageStatus()
	httpapi.JSON(w, http.StatusOK, fields{
		"sampledAt": now.UnixMilli(), "uptimeMs": now.Sub(processStarted).Milliseconds(),
		"heapUsedBytes": mem.HeapAlloc, "heapMaxBytes": heapMax, "gcTimeMs": mem.PauseTotalNs / uint64(time.Millisecond),
		"activeConnections": db.InUse, "maxConnections": db.MaxOpenConnections, "waitingConnections": nil,
		"activeStreams": s.telemetry.ActiveStreams(), "pendingWrites": storage.Pending, "unpersistedWrites": storage.Unpersisted,
		"oldestPendingMs": pendingAge(now, storage.Oldest).Milliseconds(), "storageReady": storage.Ready, "diskFreeBytes": storage.FreeBytes,
	})
}

func (s *Server) registerRuntimeMetrics() {
	m := s.telemetry
	m.GaugeFunc("gateway_durable_write_storage_ready", "Whether the compensation store is writable.", func() float64 {
		return boolSample(s.durableStorageReady())
	})
	m.GaugeFunc("gateway_durable_write_pending", "Outstanding compensation journal entries.", func() float64 {
		return float64(s.durableStorageStatus().Pending)
	})
	m.GaugeFunc("gateway_durable_write_oldest_seconds", "Age of the oldest outstanding journal entry.", func() float64 {
		return pendingAge(time.Now(), s.durableStorageStatus().Oldest).Seconds()
	})
	m.GaugeFunc("gateway_durable_write_unpersisted", "Compensation entries awaiting durable persistence.", func() float64 {
		return float64(s.durableStorageStatus().Unpersisted)
	})
	m.GaugeFunc("prism_gateway_database_ready", "Database readiness status.", func() float64 {
		return boolSample(!s.stopping.Load() && s.telemetry.Ready())
	})
	m.CounterFunc("prism_gateway_requests_total", "Proxy requests started.", func() float64 { return float64(s.requests.Load()) })
	m.CounterFunc("prism_gateway_failures_total", "Failed proxy requests.", func() float64 { return float64(s.failures.Load()) })
	m.CounterFunc("prism_gateway_dropped_logs_total", "Request logs that could neither be journaled nor inserted.", func() float64 { return float64(s.usage.Dropped()) })
	m.CounterFunc("gateway_request_log_dropped_total", "Request logs that could neither be journaled nor inserted.", func() float64 { return float64(s.usage.Dropped()) })
	m.GaugeFunc("gateway_database_connections_active", "Database connections in use.", func() float64 { return float64(s.db.Stats().InUse) })
	m.GaugeFunc("gateway_database_connections_idle", "Idle database connections.", func() float64 { return float64(s.db.Stats().Idle) })
	m.GaugeFunc("gateway_database_connections_max", "Maximum database connections.", func() float64 { return float64(s.db.Stats().MaxOpenConnections) })
	m.CounterFunc("gateway_database_connection_waits_total", "Database connection acquisition waits.", func() float64 { return float64(s.db.Stats().WaitCount) })
}
