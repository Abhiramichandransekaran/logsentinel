package api

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Rejection is one refused request, shown in the UI's Security Gate panel.
type Rejection struct {
	At       time.Time `json:"at"`
	Code     string    `json:"code"`
	Status   int       `json:"status"`
	KeyID    string    `json:"key_id,omitempty"`
	RemoteIP string    `json:"remote_ip"`
	Path     string    `json:"path"`
	Message  string    `json:"message"`
}

// Metrics are in-process counters (reset on restart; the ledger is the
// durable record).
type Metrics struct {
	started         time.Time
	Batches         atomic.Int64
	EventsAccepted  atomic.Int64
	EventsDuplicate atomic.Int64
	Replays         atomic.Int64

	mu         sync.Mutex
	rejections []Rejection // ring, newest last
	byCode     map[string]int64
	latencies  []float64 // ring of ingest latencies (ms)
	latPos     int
}

func NewMetrics() *Metrics {
	return &Metrics{started: time.Now(), byCode: map[string]int64{}, latencies: make([]float64, 0, 1024)}
}

func (m *Metrics) Reject(r Rejection) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byCode[r.Code]++
	m.rejections = append(m.rejections, r)
	if len(m.rejections) > 200 {
		m.rejections = m.rejections[len(m.rejections)-200:]
	}
}

func (m *Metrics) ObserveIngest(d time.Duration) {
	v := float64(d.Microseconds()) / 1000
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.latencies) < cap(m.latencies) {
		m.latencies = append(m.latencies, v)
		return
	}
	m.latencies[m.latPos] = v
	m.latPos = (m.latPos + 1) % len(m.latencies)
}

// Snapshot is the metrics part of GET /v1/stats.
type Snapshot struct {
	UptimeSeconds   int64            `json:"uptime_seconds"`
	Batches         int64            `json:"ingest_batches"`
	EventsAccepted  int64            `json:"events_accepted"`
	EventsDuplicate int64            `json:"events_duplicate"`
	Replays         int64            `json:"idempotent_replays"`
	RejectedTotal   int64            `json:"rejected_total"`
	RejectedByCode  map[string]int64 `json:"rejected_by_code"`
	LatencyP50      float64          `json:"ingest_latency_p50_ms"`
	LatencyP95      float64          `json:"ingest_latency_p95_ms"`
	LatencyP99      float64          `json:"ingest_latency_p99_ms"`
	Rejections      []Rejection      `json:"recent_rejections"`
	LiveNonces      int              `json:"live_nonces"`
}

func (m *Metrics) Snapshot(nonces int) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Snapshot{
		UptimeSeconds: int64(time.Since(m.started).Seconds()), Batches: m.Batches.Load(),
		EventsAccepted: m.EventsAccepted.Load(), EventsDuplicate: m.EventsDuplicate.Load(), Replays: m.Replays.Load(),
		RejectedByCode: map[string]int64{}, LiveNonces: nonces,
	}
	for k, v := range m.byCode {
		s.RejectedByCode[k] = v
		s.RejectedTotal += v
	}
	lat := append([]float64(nil), m.latencies...)
	sort.Float64s(lat)
	s.LatencyP50, s.LatencyP95, s.LatencyP99 = pct(lat, .50), pct(lat, .95), pct(lat, .99)
	s.Rejections = make([]Rejection, 0, 40)
	for i := len(m.rejections) - 1; i >= 0 && len(s.Rejections) < 40; i-- {
		s.Rejections = append(s.Rejections, m.rejections[i])
	}
	return s
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[min(len(sorted)-1, int(p*float64(len(sorted))))]
}
