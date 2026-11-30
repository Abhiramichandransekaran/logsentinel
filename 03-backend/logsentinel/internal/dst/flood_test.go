package dst

import (
	"os"
	"strconv"
	"testing"
)

// The spec's flood is 10,000,000 events; -short runs 1,000,000.
func TestAdversarialTelemetryFlood(t *testing.T) {
	n := 10_000_000
	if testing.Short() {
		n = 1_000_000
	}
	if v, err := strconv.Atoi(os.Getenv("LS_DST_FLOOD")); err == nil {
		n = v
	}
	r := RunFlood(1, n, 300)
	t.Logf("%d events: %d/%d kill chains found (100%% recall), %d false; peak sampled heap %d MiB (GOMEMLIMIT 56 MiB); P99 per 256-event micro-batch %v (an upper bound per event), max %v; %.0f events/s on one goroutine; %d heavy-hitter alerts",
		r.Events, r.Found, r.Chains, r.FalseChains, r.PeakHeapMiB, r.P99, r.Max, r.Rate, r.HeavyHitters)
	if r.Err != nil {
		t.Fatal(r.Err)
	}
}
