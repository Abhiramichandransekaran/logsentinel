package api

// v2 Module III in the app: every event, once PostgreSQL holds it, goes
// through the streaming engine (event-time watermark, heavy hitters, kill
// chains). GET /v2/detections shows the engine's state and recent results.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"sync"
	"time"

	"logsentinel/internal/chain"
	"logsentinel/internal/stream"
	"sigauth"
)

type detector struct {
	mu     sync.Mutex
	eng    *stream.Engine
	recent []stream.Output // newest last, bounded
}

const recentOutputs = 200

// EnableDetections attaches the Module III engine to the log node's projector.
func (s *Server) EnableDetections() {
	d := &detector{eng: stream.NewEngine(stream.DefaultConfig())}
	s.det = d
	s.Store.OnProjected = func(links []*chain.Link) {
		now := time.Now()
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, l := range links {
			occurred, err := time.Parse(time.RFC3339Nano, l.OccurredAt)
			if err != nil {
				continue
			}
			ev := stream.Event{Stream: l.StreamID, Actor: l.Actor, Action: l.Action, Attrs: flatAttrs(l.Payload), Occurred: occurred, Ingested: now}
			for _, o := range d.eng.Process(ev) {
				d.recent = append(d.recent, o)
			}
		}
		if len(d.recent) > recentOutputs {
			d.recent = append([]stream.Output(nil), d.recent[len(d.recent)-recentOutputs:]...)
		}
	}
}

// flatAttrs keeps the payload's top-level string and number fields.
func flatAttrs(payload string) map[string]string {
	var m map[string]any
	if json.Unmarshal([]byte(payload), &m) != nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		switch x := v.(type) {
		case string:
			out[k] = x
		case float64, bool:
			out[k] = fmt.Sprint(x)
		}
	}
	return out
}

// detections implements GET /v2/detections.
func (s *Server) detections(w http.ResponseWriter, _ *http.Request, _ *sigauth.Result) {
	d := s.det
	if d == nil {
		writeErr(w, http.StatusServiceUnavailable, "detections_unavailable", "the stream engine runs on the log node")
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	chains, hitters, late := []stream.Output{}, []stream.Output{}, []stream.Output{}
	for _, o := range d.recent {
		switch o.Kind {
		case "kill_chain":
			chains = append(chains, o)
		case "heavy_hitter", "retract", "update":
			hitters = append(hitters, o)
		case "late_beyond_horizon":
			late = append(late, o)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"watermark":            d.eng.Watermark(),
		"lateness_p995":        d.eng.LatenessP995().Round(time.Millisecond).String(),
		"allowed_lateness":     "5m0s",
		"window":               "5m0s",
		"stats":                d.eng.Stats,
		"kill_chain_registers": d.eng.Registers(),
		"kill_chains":          chains,
		"heavy_hitters":        hitters,
		"late_beyond_horizon":  late,
		"top_failed_logins":    d.eng.Top(10),
		"heap_alloc_mib":       ms.HeapAlloc >> 20,
	})
}
