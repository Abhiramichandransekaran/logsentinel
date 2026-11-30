// Command agent is a simulated service that emits HMAC-signed security events.
//
//	go run ./cmd/agent -mode story            # attack story across 4 streams
//	go run ./cmd/agent -mode load -n 2000     # benign load, concurrent workers
//	go run ./cmd/agent -mode story -prefix prod-   # write to non-demo streams
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"logsentinel/internal/client"
	"logsentinel/internal/sim"
	"sigauth"
)

// devSeed is the public development seed enrolled in config/keys.dev.json.
const devSeed = "e8876f2bdb4836d323eca2b996db0deeb3ad7e361147cda83b3ace69180626ce"

// forge plays an attacker who copied the agent's state file (its live key) and
// tries to pass a backdated batch off as signed in an older, closed epoch.
// It uses only what the thief has: the current seed and the public wire format.
func forge(base, statePath string, epoch uint64, stream string) int {
	raw, err := os.ReadFile(statePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "forge:", err)
		return 2
	}
	var st sigauth.AgentState
	_ = json.Unmarshal(raw, &st)
	seed, _ := hex.DecodeString(st.Seed)
	stolen := ed25519.NewKeyFromSeed(seed)
	body, _ := json.Marshal(sim.Batch{StreamID: stream, Events: sim.Simple(time.Now(), "forged", int(time.Now().Unix()%100000), 1)})
	req, _ := http.NewRequest(http.MethodPost, base+"/v2/logs/ingest", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(sigauth.HeaderIdempotency, fmt.Sprintf("forged-%d", time.Now().UnixNano()))
	ts, nonce := strconv.FormatInt(time.Now().UnixMilli(), 10), sigauth.NewNonce()
	sts := sigauth.EdStringToSign(st.ID, epoch, req.Method, req.URL.RequestURI(), ts, nonce, req.Header.Get(sigauth.HeaderIdempotency), body)
	req.Header.Set(sigauth.HeaderAgent, st.ID)
	req.Header.Set(sigauth.HeaderEpoch, strconv.FormatUint(epoch, 10))
	req.Header.Set(sigauth.HeaderTimestamp, ts)
	req.Header.Set(sigauth.HeaderNonce, nonce)
	req.Header.Set(sigauth.HeaderSignature, base64.StdEncoding.EncodeToString(ed25519.Sign(stolen, []byte(sts))))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "forge:", err)
		return 2
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	fmt.Printf("ATTACK: stolen epoch-%d key, claiming epoch %d\nserver: HTTP %d %s\n", st.Epoch, epoch, resp.StatusCode, out)
	if resp.StatusCode < 300 && epoch == st.Epoch {
		fmt.Println("RESULT: accepted, as expected: a stolen LIVE key signs for the current epoch until the agent rotates.")
		fmt.Println("        Forward security protects the closed epochs; the event is stamped with the epoch that signed it.")
		return 0
	}
	if resp.StatusCode < 300 {
		fmt.Println("RESULT: FORGERY OF A CLOSED EPOCH ACCEPTED (this must never happen)")
		return 1
	}
	fmt.Println("RESULT: forgery rejected")
	return 0
}

// replayAttack captures one genuine signed request and sends it again,
// byte for byte, optionally to a different API node.
func replayAttack(c *client.Client, stream, to string) int {
	body, _ := json.Marshal(sim.Batch{StreamID: stream, Events: sim.Simple(time.Now(), "replay", int(time.Now().Unix()%100000), 1)})
	req, err := c.Prepare(context.Background(), http.MethodPost, "/v2/logs/ingest", fmt.Sprintf("replay-%d", time.Now().UnixNano()), body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "replay:", err)
		return 2
	}
	first, err := c.Send(req, body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "replay:", err)
		return 2
	}
	fmt.Printf("genuine request  -> %s: HTTP %d\n", c.BaseURL, first.Status)
	captured := req.Clone(context.Background())
	if to != "" {
		u, _ := neturl.Parse(to + "/v2/logs/ingest")
		captured.URL, captured.Host = u, ""
	} else {
		to = c.BaseURL
	}
	again, err := c.Send(captured, body)
	if err != nil {
		fmt.Fprintln(os.Stderr, "replay:", err)
		return 2
	}
	fmt.Printf("ATTACK: identical bytes replayed -> %s: HTTP %d %s\n", to, again.Status, again.Body)
	if again.Status < 300 {
		fmt.Println("RESULT: REPLAY ACCEPTED (this must never happen)")
		return 1
	}
	fmt.Println("RESULT: replay rejected")
	return 0
}

// loadAgent resumes from the state file, or starts at epoch 0 from the seed.
// Every rotation overwrites the file, so only the current key is ever on disk.
func loadAgent(path, id, seedHex string) (*sigauth.Agent, error) {
	var a *sigauth.Agent
	if raw, err := os.ReadFile(path); err == nil {
		var st sigauth.AgentState
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if a, err = sigauth.RestoreAgent(st); err != nil {
			return nil, err
		}
	} else {
		if seedHex == "" {
			seedHex = devSeed
		}
		seed, err := hex.DecodeString(seedHex)
		if err != nil {
			return nil, fmt.Errorf("seed: %w", err)
		}
		if a, err = sigauth.NewAgent(id, seed); err != nil {
			return nil, err
		}
	}
	save := func(st sigauth.AgentState) {
		b, _ := json.MarshalIndent(st, "", "  ")
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err == nil {
			_ = os.Rename(tmp, path)
		}
	}
	a.OnChange = save
	save(a.State())
	return a, nil
}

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
	v2 := flag.Bool("v2", false, "sign with the v2 forward-secure Ed25519 ratchet (POST /v2/logs/ingest)")
	agentID := flag.String("agent", "agent-v2", "v2 agent id")
	seedHex := flag.String("seed", os.Getenv("LS_AGENT_SEED"), "v2 epoch-0 seed, hex (or LS_AGENT_SEED); used only when -state does not exist yet")
	statePath := flag.String("state", "agent-v2.state.json", "v2 state file: the CURRENT epoch key, overwritten at every rotation")
	keygen := flag.Bool("keygen", false, "print a new v2 seed and the public key to enrol, then exit")
	rotate := flag.Bool("rotate", false, "v2: rotate to the next epoch before sending (as on suspected compromise)")
	claim := flag.Int("claim-epoch", -1, "v2 ATTACK DEMO: steal the key in -state and sign one batch claiming this (older) epoch")
	replayDemo := flag.Bool("replay", false, "v2 ATTACK DEMO: send one signed batch, then replay the identical bytes")
	replayURL := flag.String("replay-to", "", "with -replay: send the replay to this base URL (another API node); default the same server")
	flag.Parse()
	if *keygen {
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			panic(err)
		}
		fmt.Printf("seed (give to the agent only):    %s\npublic_key (put in the keyring):  %s\n", hex.EncodeToString(seed), hex.EncodeToString(sigauth.PublicKeyForSeed(seed)))
		return
	}
	if *secret == "" {
		*secret = "dev-ingest-7c1e4b9a2f6d0835" // matches config/keys.dev.json
	}
	c := client.New(*url, *keyID, *secret)
	if *v2 {
		a, err := loadAgent(*statePath, *agentID, *seedHex)
		if err != nil {
			fmt.Fprintln(os.Stderr, "agent:", err)
			os.Exit(2)
		}
		c.Agent = a
		fmt.Printf("v2 agent %s at epoch %d (state %s)\n", a.ID(), a.Epoch(), *statePath)
		if *claim >= 0 {
			os.Exit(forge(*url, *statePath, uint64(*claim), *stream))
		}
		if *replayDemo {
			os.Exit(replayAttack(c, *stream, *replayURL))
		}
		if *rotate {
			if err := a.Rotate(); err != nil {
				fmt.Fprintln(os.Stderr, "agent:", err)
				os.Exit(2)
			}
			fmt.Printf("rotated now: epoch %d (old key wiped)\n", a.Epoch())
		}
		defer func() {
			fmt.Printf("v2 agent %s now at epoch %d, %d announcement(s) not yet acknowledged\n", a.ID(), a.Epoch(), len(a.Pending()))
		}()
	}
	ctx := context.Background()
	run := fmt.Sprintf("agent%d", time.Now().UnixNano()) // unique per run: two runs in one second must not share Idempotency-Keys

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
