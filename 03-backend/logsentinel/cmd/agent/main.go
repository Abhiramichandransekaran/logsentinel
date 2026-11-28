// Command agent is a simulated service that emits HMAC-signed security events.
//
//	go run ./cmd/agent -mode story            # attack story across 4 streams
//	go run ./cmd/agent -mode load -n 2000     # benign load, concurrent workers
//	go run ./cmd/agent -mode story -prefix prod-   # write to non-demo streams
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"logsentinel/internal/client"
	"logsentinel/internal/sim"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8080", "LogSentinel base URL")
	keyID := flag.String("key", "agent-ingest", "key id")
	secret := flag.String("secret", os.Getenv("LS_AGENT_SECRET"), "key secret (or LS_AGENT_SECRET)")
	mode := flag.String("mode", "story", "story | load")
	prefix := flag.String("prefix", "demo-", "stream prefix for story mode")
	stream := flag.String("stream", "demo-load", "stream for load mode")
	n := flag.Int("n", 1000, "events for load mode")
	batch := flag.Int("batch", 50, "events per request")
	workers := flag.Int("workers", 16, "concurrent senders")
	flag.Parse()
	if *secret == "" {
		*secret = "dev-ingest-7c1e4b9a2f6d0835" // matches config/keys.dev.json
	}
	c := client.New(*url, *keyID, *secret)
	ctx := context.Background()
	run := fmt.Sprintf("agent%d", time.Now().Unix())

	var batches []sim.Batch
	switch *mode {
	case "story":
		batches = sim.Story(time.Now(), *prefix, run, time.Now().UnixNano(), *batch)
	case "load":
		for i := 0; i < *n; i += *batch {
			batches = append(batches, sim.Batch{StreamID: *stream, Events: sim.Simple(time.Now(), run, i, min(*batch, *n-i))})
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown mode")
		os.Exit(2)
	}

	type job struct {
		i int
		b sim.Batch
	}
	jobs := make(chan job)
	var accepted, failed atomic.Int64
	var wg sync.WaitGroup
	t0 := time.Now()
	// Story mode keeps per-stream order by using one worker; load mode fans out.
	w := *workers
	if *mode == "story" {
		w = 1
	}
	for range w {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				body, _ := json.Marshal(j.b)
				r, err := c.Ingest(ctx, fmt.Sprintf("%s-%05d", run, j.i), body)
				if err != nil || r.Status >= 300 {
					failed.Add(1)
					if err != nil {
						fmt.Fprintln(os.Stderr, "error:", err)
					} else {
						fmt.Fprintf(os.Stderr, "HTTP %d: %s\n", r.Status, r.Body)
					}
					continue
				}
				var resp struct {
					Accepted int `json:"accepted"`
				}
				_ = json.Unmarshal(r.Body, &resp)
				accepted.Add(int64(resp.Accepted))
			}
		}()
	}
	for i, b := range batches {
		jobs <- job{i, b}
	}
	close(jobs)
	wg.Wait()
	el := time.Since(t0)
	fmt.Printf("sent %d batches: %d events accepted, %d failed requests in %s (%.0f events/s)\n",
		len(batches), accepted.Load(), failed.Load(), el.Round(time.Millisecond), float64(accepted.Load())/el.Seconds())
}
