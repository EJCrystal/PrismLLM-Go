// Package metrics owns the gateway's Prometheus registry and metric definitions.
package metrics

import (
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Registry isolates a gateway instance's metrics from other servers in the process.
type Registry struct {
	registerer *prometheus.Registry
	handler    http.Handler
	streams    atomic.Int64

	requests, upstreamAttempts, upstreamErrors, retries, cooldowns, rateSkips, quotaRejections        *prometheus.CounterVec
	conversions, conversionFailures, settlementFailures, notificationFailures, notificationDeliveries *prometheus.CounterVec
	keyDisabled, responsesWebSocketRejections, cooldownSkips                                          *prometheus.CounterVec
	requestDuration, ttft                                                                             *prometheus.HistogramVec
	tokens, keyOutcomeWait                                                                            *prometheus.SummaryVec
	keyOutcomeWaitMax                                                                                 *keyOutcomeWaitMax
	databaseReady                                                                                     atomic.Bool
	LogWriteFailures, AuditWriteFailures, KeyDisableFailures, NotificationDrops                       prometheus.Counter
}

func New() *Registry {
	registry := prometheus.NewRegistry()
	m := &Registry{registerer: registry, handler: promhttp.HandlerFor(registry, promhttp.HandlerOpts{})}
	m.requests = m.counterVec("gateway_requests_total", "Completed proxy requests.", "alias", "channel", "status", "outcome")
	m.requestDuration = m.histogram("gateway_request_duration_seconds", "Complete client request latency.",
		[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15, 30, 60, 120, 300, 600},
		"alias", "channel", "status", "outcome")
	m.ttft = m.histogram("gateway_ttft_seconds", "Time to first stream data.",
		[]float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 15, 20, 25, 30, 40, 60, 90, 120}, "alias", "channel")
	m.tokens = prometheus.NewSummaryVec(prometheus.SummaryOpts{Name: "gateway_tokens", Help: "Tokens reported by the upstream."}, []string{"alias", "kind"})
	m.keyOutcomeWait = prometheus.NewSummaryVec(prometheus.SummaryOpts{
		Name: "gateway_key_outcome_wait_seconds", Help: "Time spent checking or waiting for pending key outcomes.",
	}, []string{"result"})
	m.keyOutcomeWaitMax = newKeyOutcomeWaitMax()
	registry.MustRegister(m.tokens, m.keyOutcomeWait, m.keyOutcomeWaitMax)
	m.upstreamAttempts = m.counterVec("gateway_upstream_attempts_total", "Upstream attempts.", "channel", "outcome")
	m.upstreamErrors = m.counterVec("gateway_upstream_errors_total", "Upstream errors.", "channel", "code")
	m.retries = m.counterVec("gateway_upstream_retries_total", "Upstream retry transitions.", "from_channel", "to_channel", "reason")
	m.cooldownSkips = m.counterVec("gateway_upstream_cooldown_skips_total", "Candidates skipped due to cooldown.", "channel")
	m.cooldowns = m.counterVec("gateway_upstream_cooldown_started_total", "Upstream cooldowns started.", "channel", "reason")
	m.rateSkips = m.counterVec("gateway_upstream_key_rate_limit_skips_total", "Candidates skipped due to upstream key limits.", "channel", "reason")
	m.quotaRejections = m.counterVec("gateway_quota_rejections_total", "Requests rejected by client quota or rate limits.", "reason")
	m.conversions = m.counterVec("gateway_protocol_conversions_total", "Protocol conversions.", "from", "to")
	m.conversionFailures = m.counterVec("gateway_protocol_conversion_failures_total", "Protocol conversion failures.", "from", "to", "reason")
	m.responsesWebSocketRejections = m.counterVec("gateway_responses_ws_rejections_total", "Rejected Responses WebSocket upgrades.", "reason")
	m.keyDisabled = m.counterVec("gateway_key_auto_disabled_total", "Upstream keys automatically disabled.", "channel", "reason")
	m.KeyDisableFailures = m.counter("gateway_key_auto_disable_write_failures_total", "Failed upstream key auto-disable writes.")
	m.LogWriteFailures = m.counter("gateway_request_log_write_failures_total", "Request log persistence failures.")
	m.AuditWriteFailures = m.counter("gateway_admin_audit_write_failures_total", "Management audit persistence failures.")
	m.NotificationDrops = m.counter("gateway_notification_observations_dropped_total", "Dropped notification observations.")
	m.notificationFailures = m.counterVec("gateway_notification_failures_total", "Failures in notification workers.", "stage")
	m.notificationDeliveries = m.counterVec("gateway_notification_deliveries_total", "Persisted notification delivery results.", "status")
	m.settlementFailures = m.counterVec("gateway_request_settlement_failures_total", "Request finalization failures.", "stage")
	for _, stage := range []string{"pricing", "quota", "channel_quota", "metrics", "request_log", "durable_write"} {
		m.settlementFailures.WithLabelValues(stage)
	}
	m.GaugeFunc("gateway_database_ready", "Database readiness status.", func() float64 {
		if m.Ready() {
			return 1
		}
		return 0
	})
	m.GaugeFunc("gateway_active_streams", "In-flight streaming requests.", func() float64 { return float64(m.ActiveStreams()) })
	return m
}

func (m *Registry) Handler() http.Handler { return m.handler }

func (m *Registry) GaugeFunc(name, help string, value func() float64) {
	m.registerer.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: name, Help: help}, value))
}

func (m *Registry) CounterFunc(name, help string, value func() float64) {
	m.registerer.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: name, Help: help}, value))
}

func (m *Registry) counter(name, help string) prometheus.Counter {
	c := prometheus.NewCounter(prometheus.CounterOpts{Name: name, Help: help})
	m.registerer.MustRegister(c)
	return c
}

func (m *Registry) counterVec(name, help string, labels ...string) *prometheus.CounterVec {
	c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
	m.registerer.MustRegister(c)
	return c
}

func (m *Registry) Ready() bool { return m.databaseReady.Load() }

func (m *Registry) SetDatabaseReady(ready bool) { m.databaseReady.Store(ready) }

func (m *Registry) histogram(name, help string, buckets []float64, labels ...string) *prometheus.HistogramVec {
	h := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: name, Help: help, Buckets: buckets}, labels)
	m.registerer.MustRegister(h)
	return h
}

func (m *Registry) ActiveStreams() int64 { return m.streams.Load() }

func (m *Registry) BeginStream() { m.streams.Add(1) }

func (m *Registry) EndStream() { m.streams.Add(-1) }

func outcome(failed bool) string {
	if failed {
		return "error"
	}
	return "success"
}

func (m *Registry) Request(alias, channel string, status int, durationMs int64, failed bool) {
	if channel == "" {
		alias, channel = "unresolved", "none"
	}
	statusLabel, result := strconv.Itoa(status), outcome(failed || status >= 400)
	m.requests.WithLabelValues(alias, channel, statusLabel, result).Inc()
	m.requestDuration.WithLabelValues(alias, channel, statusLabel, result).Observe(float64(durationMs) / 1000)
}

func (m *Registry) FirstToken(alias, channel string, ms int64) {
	m.ttft.WithLabelValues(alias, channel).Observe(float64(ms) / 1000)
}

func (m *Registry) Tokens(alias, kind string, count int64) {
	m.tokens.WithLabelValues(alias, kind).Observe(float64(count))
}

func (m *Registry) UpstreamAttempt(channel, code string) {
	if code != "" {
		m.upstreamErrors.WithLabelValues(channel, code).Inc()
	}
	m.upstreamAttempts.WithLabelValues(channel, outcome(code != "")).Inc()
}

func (m *Registry) UpstreamRetry(from, to, reason string) {
	m.retries.WithLabelValues(from, to, reason).Inc()
}

func (m *Registry) CooldownSkipped(channel string) { m.cooldownSkips.WithLabelValues(channel).Inc() }

func (m *Registry) CooldownStarted(channel, reason string) {
	m.cooldowns.WithLabelValues(channel, reason).Inc()
}

func (m *Registry) KeyRateLimitSkipped(channel, reason string) {
	m.rateSkips.WithLabelValues(channel, reason).Inc()
}

func (m *Registry) QuotaRejected(reason string) { m.quotaRejections.WithLabelValues(reason).Inc() }

func (m *Registry) ProtocolConversion(from, to string) { m.conversions.WithLabelValues(from, to).Inc() }

func (m *Registry) ProtocolConversionFailed(from, to, reason string) {
	m.conversionFailures.WithLabelValues(from, to, reason).Inc()
}

func (m *Registry) SettlementFailed(stage string) { m.settlementFailures.WithLabelValues(stage).Inc() }

func (m *Registry) NotificationFailed(stage string) {
	m.notificationFailures.WithLabelValues(stage).Inc()
}

func (m *Registry) NotificationDelivery(status string) {
	m.notificationDeliveries.WithLabelValues(status).Inc()
}

func (m *Registry) KeyDisabled(channel, reason string) {
	m.keyDisabled.WithLabelValues(channel, reason).Inc()
}

func (m *Registry) KeyOutcomeWait(result string, duration time.Duration) {
	switch result {
	case "confirmed", "timeout", "failure_pending", "database_unavailable":
		seconds := duration.Seconds()
		m.keyOutcomeWait.WithLabelValues(result).Observe(seconds)
		m.keyOutcomeWaitMax.observe(result, seconds)
	}
}

func (m *Registry) ResponsesWebSocketRejected(reason string) {
	m.responsesWebSocketRejections.WithLabelValues(reason).Inc()
}
