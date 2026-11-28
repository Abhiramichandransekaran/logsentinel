package forensics

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"logsentinel/internal/store"
)

func row(t time.Time, actor, action string, p map[string]any) store.EventRow {
	b, _ := json.Marshal(p)
	return store.EventRow{StreamID: "auth", OccurredAt: t, Actor: actor, Action: action, Payload: b}
}

func scoped(ip, scope string, extra map[string]any) map[string]any {
	p := map[string]any{"source_ip": ip, "outcome": "success", "_ls": map[string]any{"ip_scope": scope}}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

// Regression: internal DHCP churn must not be reported as session hijacking,
// while hops across public IPs must be.
func TestIPHoppingIgnoresPrivateChurn(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	var rows []store.EventRow
	for i := 0; i < 6; i++ {
		rows = append(rows, row(t0.Add(time.Duration(i)*time.Minute), "alice", "auth.login", scoped(fmt.Sprintf("10.0.0.%d", i), "private", nil)))
	}
	for i, ip := range []string{"198.51.100.1", "102.88.4.1", "5.188.62.2"} {
		rows = append(rows, row(t0.Add(time.Duration(i)*time.Minute), "bob", "auth.token.use", scoped(ip, "public", nil)))
	}
	r := Analyze(rows, t0, t0.Add(time.Hour), Defaults(), []string{"auth"})
	var hops []string
	for _, in := range r.Incidents {
		if in.Rule == "ip_hopping" {
			hops = append(hops, in.Actor)
		}
	}
	if len(hops) != 1 || hops[0] != "bob" {
		t.Fatalf("want only bob flagged, got %v", hops)
	}
}

// A token lifetime only explains incidents that involve the token's owner.
func TestTokenCorrelationRequiresOwner(t *testing.T) {
	t0 := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	rows := []store.EventRow{row(t0, "bob", "token.issue", map[string]any{"token_id": "tok-1", "ttl_seconds": 3600})}
	for i := 0; i < 10; i++ {
		rows = append(rows, row(t0.Add(time.Duration(10+i)*time.Second), "admin", "auth.login", map[string]any{"source_ip": "1.2.3.4", "outcome": "failure"}))
	}
	r := Analyze(rows, t0, t0.Add(time.Hour), Defaults(), []string{"auth"})
	if len(r.Incidents) == 0 {
		t.Fatal("expected a brute-force incident")
	}
	if len(r.Correlations) != 0 {
		t.Fatalf("bob's token must not explain an attack on admin: %+v", r.Correlations)
	}
}
