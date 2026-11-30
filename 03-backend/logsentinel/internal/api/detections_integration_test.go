package api

import (
	"encoding/json"
	"testing"
	"time"

	"logsentinel/internal/sim"
)

// Module III in the app: the Lab's attack story (36 failed logins on admin,
// a success, a role grant, a data export, across separate streams) is
// recognised as a kill chain by the engine fed from the projector.
func TestDetectionsFindStoryKillChain(t *testing.T) {
	e := newEnv(t)
	e.srv.EnableDetections()
	prefix := uniq("demo-it-det") + "-"
	for i, b := range sim.Story(time.Now(), prefix, "det", 42, 50) {
		body, _ := json.Marshal(b)
		if r, err := e.agent.Ingest(t.Context(), prefix+string(rune('a'+i%26))+time.Now().Format("150405.000000"), body); err != nil || r.Status >= 300 {
			t.Fatalf("story batch %d: %v %d %s", i, err, r.Status, r.Body)
		}
	}
	var out struct {
		KillChains []struct {
			Key string `json:"key"`
		} `json:"kill_chains"`
		Stats map[string]uint64 `json:"stats"`
	}
	if st := e.get("/v2/detections", &out); st != 200 {
		t.Fatalf("status %d", st)
	}
	found := false
	for _, c := range out.KillChains {
		found = found || c.Key == "admin"
	}
	if !found {
		t.Fatalf("admin's kill chain not detected: %+v", out)
	}
	t.Logf("kill chains %v, stats %v", out.KillChains, out.Stats)
}
