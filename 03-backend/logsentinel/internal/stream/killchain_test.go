package stream

import "testing"

// Found live: admin's chain had 36 failed logins, so after it was reported, a
// later admin sign-in completed "another" chain starting at the 2nd failure, and
// so on. One attack must give one alert; a new attack after it gives a new one.
func TestKillChainOverlappingStartsReportedOnce(t *testing.T) {
	sig, err := Compile("pe: auth.login[outcome=failure]>=10 -> auth.login[outcome=success] -> iam.role.grant -> data.export within 1h")
	if err != nil {
		t.Fatal(err)
	}
	f := NewSFA([]Signature{sig}, 100)
	var got []ChainMatch
	feed := func(action, outcome string, ms int64) {
		got = append(got, f.Process("admin", action, map[string]string{"outcome": outcome}, ms)...)
	}
	const t0 = int64(1_000_000_000)
	for i := range int64(36) {
		feed("auth.login", "failure", t0+i*1000)
	}
	feed("auth.login", "success", t0+40_000)
	feed("iam.role.grant", "success", t0+50_000)
	feed("data.export", "success", t0+60_000)
	// Later normal activity by the same actor, within the hour.
	feed("auth.login", "success", t0+70_000)
	feed("iam.role.grant", "success", t0+75_000)
	feed("data.export", "success", t0+80_000)
	if len(got) != 1 {
		t.Fatalf("one attack reported %d times: %+v", len(got), got)
	}
	// A second, separate attack after the first one ended is a new alert.
	for i := range int64(10) {
		feed("auth.login", "failure", t0+100_000+i*1000)
	}
	feed("auth.login", "success", t0+120_000)
	feed("iam.role.grant", "success", t0+130_000)
	feed("data.export", "success", t0+140_000)
	if len(got) != 2 {
		t.Fatalf("second attack: %d alerts in total, want 2: %+v", len(got), got)
	}
	if got[1].Start.UnixMilli() != t0+100_000 {
		t.Fatalf("second alert starts at %d, want %d", got[1].Start.UnixMilli(), t0+100_000)
	}
}
