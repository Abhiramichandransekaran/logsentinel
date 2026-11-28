// Package sim generates realistic security telemetry with an embedded attack
// story, used by the simulated agents (cmd/agent) and the Forensics Lab.
//
// Timeline (minutes before "now"):
//
//	-55..-47  maintenance window "db-index-rebuild"
//	-40       token tok-bob-7f3a issued to bob (TTL 1h)
//	-34..-19  deployment auth-service v2.4.0
//	-31..-26  brute force on "admin" from Tor-like exit IPs (36 failures)
//	-25.5     ...attacker succeeds as admin
//	-24       admin grants itself "superadmin"
//	-22..-20  customer export, payments DB dump, bucket download
//	-17..-12  bob's token used from 4 countries (session hijack)
//	-14..-11  password spray: 10 accounts from one IP
//
// Background: 10 employees with stable IPs log in and read data normally.
package sim

import (
	"fmt"
	"math/rand"
	"sort"
	"time"
)

// Event matches the ingest API's event schema.
type Event struct {
	EventID    string         `json:"event_id"`
	OccurredAt string         `json:"occurred_at"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	Severity   string         `json:"severity"`
	Payload    map[string]any `json:"payload"`
	at         time.Time
}

// Batch is one ingest request body.
type Batch struct {
	StreamID string  `json:"stream_id"`
	Events   []Event `json:"events"`
}

var users = []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy"}

// Story builds batches (<= batchSize events each) for streams
// <prefix>auth, <prefix>iam, <prefix>data and <prefix>ops.
func Story(now time.Time, prefix, run string, seed int64, batchSize int) []Batch {
	r := rand.New(rand.NewSource(seed))
	streams := map[string][]Event{}
	n := 0
	add := func(stream string, at time.Time, actor, action, sev string, p map[string]any) {
		n++
		streams[prefix+stream] = append(streams[prefix+stream], Event{
			EventID: fmt.Sprintf("%s-%05d", run, n), at: at, OccurredAt: at.UTC().Format(time.RFC3339Nano),
			Actor: actor, Action: action, Severity: sev, Payload: p,
		})
	}
	T := func(minAgo float64) time.Time { return now.Add(-time.Duration(minAgo * float64(time.Minute))) }
	home := map[string]string{}
	for i, u := range users {
		home[u] = fmt.Sprintf("10.20.%d.%d", 1+i/4, 10+i)
	}

	// --- background activity -------------------------------------------------
	for _, u := range users {
		for m := 58.0 - r.Float64()*6; m > 0.5; m -= 6 + r.Float64()*9 {
			add("auth", T(m), u, "auth.login", "info", map[string]any{"source_ip": home[u], "outcome": "success", "method": "password+totp", "user_agent": "Mozilla/5.0"})
			if r.Intn(9) == 0 {
				add("auth", T(m+0.2), u, "auth.login", "low", map[string]any{"source_ip": home[u], "outcome": "failure", "reason": "bad_password"})
			}
			add("data", T(m-0.4-r.Float64()), u, "data.read", "info", map[string]any{"source_ip": home[u], "resource": fmt.Sprintf("tickets/%d", 1000+r.Intn(9000)), "rows": 1 + r.Intn(40)})
		}
	}

	// --- context windows -------------------------------------------------------
	add("ops", T(55), "change-bot", "maintenance.start", "info", map[string]any{"window_id": "m-311", "reason": "db-index-rebuild"})
	add("ops", T(47), "change-bot", "maintenance.end", "info", map[string]any{"window_id": "m-311", "reason": "db-index-rebuild"})
	add("auth", T(40), "bob", "token.issue", "info", map[string]any{"token_id": "tok-bob-7f3a", "ttl_seconds": 3600, "source_ip": home["bob"], "outcome": "success"})
	add("ops", T(34), "deploy-bot", "deploy.start", "info", map[string]any{"window_id": "d-42", "service": "auth-service", "version": "v2.4.0", "change": "relaxed login rate-limit"})
	add("ops", T(19), "deploy-bot", "deploy.end", "info", map[string]any{"window_id": "d-42", "service": "auth-service", "version": "v2.4.0"})

	// --- 1. brute force on admin --------------------------------------------------
	exits := []string{"185.220.101.7", "185.220.101.12", "185.220.101.33"}
	for i := 0; i < 36; i++ {
		add("auth", T(31-float64(i)*0.135), "admin", "auth.login", "medium", map[string]any{"source_ip": exits[i%3], "outcome": "failure", "reason": "bad_password", "user_agent": "python-requests/2.31"})
	}
	add("auth", T(25.5), "admin", "auth.login", "high", map[string]any{"source_ip": exits[0], "outcome": "success", "method": "password", "mfa": "not_enrolled"})

	// --- 2. privilege escalation then data access -------------------------------
	add("iam", T(24), "admin", "iam.role.grant", "high", map[string]any{"source_ip": exits[0], "role": "superadmin", "target": "admin", "outcome": "success"})
	add("data", T(22), "admin", "data.export", "critical", map[string]any{"source_ip": exits[0], "table": "customers", "rows": 182344, "format": "csv"})
	add("data", T(21), "admin", "db.dump", "critical", map[string]any{"source_ip": exits[0], "database": "payments", "bytes": 734003200})
	add("data", T(20), "admin", "storage.download", "high", map[string]any{"source_ip": exits[0], "bucket": "finance-reports", "objects": 412})

	// --- 3. session hijack: bob's token from 4 countries -------------------------
	hop := []struct{ ip, geo string }{{"198.51.100.23", "NL"}, {"102.88.4.1", "NG"}, {"41.77.9.12", "MA"}, {"5.188.62.2", "RU"}}
	for i, h := range hop {
		add("auth", T(17-float64(i)*1.6), "bob", "auth.token.use", "medium", map[string]any{"source_ip": h.ip, "geo": h.geo, "token_id": "tok-bob-7f3a", "outcome": "success"})
	}

	// --- 4. password spray -------------------------------------------------------
	for i, u := range users {
		add("auth", T(14-float64(i)*0.3), u, "auth.login", "medium", map[string]any{"source_ip": "45.155.205.99", "outcome": "failure", "reason": "bad_password", "user_agent": "curl/8.4"})
	}

	// Chain order follows occurrence order inside each stream.
	var out []Batch
	ids := make([]string, 0, len(streams))
	for id := range streams {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		evs := streams[id]
		sort.SliceStable(evs, func(i, j int) bool { return evs[i].at.Before(evs[j].at) })
		for i := 0; i < len(evs); i += batchSize {
			out = append(out, Batch{StreamID: id, Events: evs[i:min(i+batchSize, len(evs))]})
		}
	}
	return out
}

// Simple returns `count` benign events for load tests.
func Simple(now time.Time, run string, from, count int) []Event {
	out := make([]Event, count)
	for i := range out {
		u := users[(from+i)%len(users)]
		out[i] = Event{EventID: fmt.Sprintf("%s-%06d", run, from+i), OccurredAt: now.UTC().Format(time.RFC3339Nano), Actor: u,
			Action: "auth.login", Severity: "info", Payload: map[string]any{"source_ip": fmt.Sprintf("10.9.0.%d", 1+(from+i)%len(users)), "outcome": "success"}}
	}
	return out
}
