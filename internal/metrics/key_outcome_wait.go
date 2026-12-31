package metrics

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Micrometer's default Prometheus timer retains a rolling maximum over
// three one-minute buckets, with a zero maximum after the samples expire.
const keyOutcomeWaitMaxBuckets = 3

type waitMaxBucket struct {
	minute int64
	max    float64
}

type waitMaxWindow struct {
	start   time.Time
	buckets [keyOutcomeWaitMaxBuckets]waitMaxBucket
}

type keyOutcomeWaitMax struct {
	desc    *prometheus.Desc
	mu      sync.Mutex
	results map[string]*waitMaxWindow
}

func newKeyOutcomeWaitMax() *keyOutcomeWaitMax {
	return &keyOutcomeWaitMax{
		desc: prometheus.NewDesc("gateway_key_outcome_wait_seconds_max",
			"Maximum recent key outcome wait duration.", []string{"result"}, nil),
		results: make(map[string]*waitMaxWindow),
	}
}

func (m *keyOutcomeWaitMax) observe(result string, seconds float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	window := m.results[result]
	if window == nil {
		window = &waitMaxWindow{start: time.Now()}
		m.results[result] = window
	}
	minute := int64(time.Since(window.start) / time.Minute)
	bucket := &window.buckets[minute%keyOutcomeWaitMaxBuckets]
	if bucket.minute != minute {
		*bucket = waitMaxBucket{minute: minute}
	}
	bucket.max = max(bucket.max, seconds)
}

func (m *keyOutcomeWaitMax) Describe(ch chan<- *prometheus.Desc) { ch <- m.desc }

func (m *keyOutcomeWaitMax) Collect(ch chan<- prometheus.Metric) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for result, window := range m.results {
		minute := int64(time.Since(window.start) / time.Minute)
		var seconds float64
		for _, bucket := range window.buckets {
			if minute-bucket.minute < keyOutcomeWaitMaxBuckets {
				seconds = max(seconds, bucket.max)
			}
		}
		ch <- prometheus.MustNewConstMetric(m.desc, prometheus.GaugeValue, seconds, result)
	}
}
