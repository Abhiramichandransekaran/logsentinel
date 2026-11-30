package stream

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// BenchmarkProcess: pre-built events (no generation garbage in the loop).
func BenchmarkProcess(b *testing.B) {
	rng := rand.New(rand.NewSource(7))
	const n = 1 << 18
	evs := make([]Event, n)
	for k := range evs {
		now := base.Add(time.Duration(k) * 4 * time.Microsecond)
		occurred := now.Add(-time.Duration(rng.Intn(290_000)) * time.Millisecond)
		if k%3 == 0 {
			evs[k] = ev(fmt.Sprintf("s%d", k%5000), "data.read", "success", occurred, now)
		} else {
			evs[k] = fail(fmt.Sprintf("u%d", k%100000), fmt.Sprintf("10.%d.%d.%d", k/65536%256, k/256%256, k%256), occurred, now)
		}
	}
	e := NewEngine(DefaultConfig())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		x := evs[i%n]
		shift := time.Duration(i/n) * time.Duration(n) * 4 * time.Microsecond
		x.Occurred, x.Ingested = x.Occurred.Add(shift), x.Ingested.Add(shift)
		e.Process(x)
	}
}
