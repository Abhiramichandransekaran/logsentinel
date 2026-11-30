// Command mmr-audit is an independent auditor for LogSentinel's Merkle
// Mountain Range (v2 Module I). It trusts nothing the server says: every
// proof is checked locally with the standalone verifiers in package mmr.
//
//	go run ./cmd/mmr-audit -key <audit bearer key>                      # check the log only grew
//	go run ./cmd/mmr-audit -key <key> -stream demo-auth -seq 12         # ... and prove one event
//
// What it checks:
//   - Consistency: the tree head saved by the previous run (in -state) must
//     be a prefix of today's tree. A server that rewrote history, or showed
//     this auditor a different history than others (split view), fails here.
//   - Inclusion: the event's leaf is in today's tree (log2(size) hashes).
//   - Event: the event as the server returns it today must hash to that
//     leaf. An edited database row fails here.
//
// Exit status 0 = all checks VALID, 1 = a check failed, 2 = could not run.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"logsentinel/internal/api"
	"mmr"
)

type savedHead struct {
	URL     string `json:"url"`
	Size    uint64 `json:"size"`
	Root    string `json:"root"`
	SavedAt string `json:"saved_at"`
}

var (
	base   = flag.String("url", "http://localhost:8080", "LogSentinel base URL")
	key    = flag.String("key", os.Getenv("LS_AUDIT_KEY"), "bearer API key with the audit scope (or $LS_AUDIT_KEY)")
	stream = flag.String("stream", "", "stream_id of an event to prove")
	seq    = flag.Int64("seq", 0, "seq_no of that event")
	state  = flag.String("state", "mmr-audit-head.json", "file holding the head this auditor saw last time")
)

func main() {
	flag.Parse()
	if *key == "" {
		fmt.Fprintln(os.Stderr, "need -key or $LS_AUDIT_KEY (an API key with the audit scope)")
		os.Exit(2)
	}
	failed := false

	var head api.V2Head
	must(get("/v2/tree/head", &head))
	root := mustHash(head.Root)
	fmt.Printf("server:  %s\nhead:    %d leaves, root %s\n", *base, head.Size, head.Root)

	// 1. Consistency with what this auditor saw before.
	keepOld := false
	if old, err := loadHead(); err == nil && old.URL == *base && old.Size > 0 {
		fmt.Printf("\nsaved:   %d leaves, root %s (%s)\n", old.Size, old.Root, old.SavedAt)
		switch {
		case old.Size > head.Size:
			fmt.Printf("  -> REWRITE DETECTED: the log shrank from %d to %d leaves\n", old.Size, head.Size)
			failed, keepOld = true, true
		case old.Size == head.Size:
			if old.Root == head.Root {
				fmt.Println("  -> VALID: no new leaves, same root")
			} else {
				fmt.Println("  -> SPLIT VIEW DETECTED: same size, different root")
				failed, keepOld = true, true
			}
		default:
			var c api.V2Consistency
			must(get(fmt.Sprintf("/v2/proof/consistency?first=%d&second=%d", old.Size, head.Size), &c))
			err := mmr.VerifyConsistency(old.Size, head.Size, mustHash(old.Root), root, mustHashes(c.Path))
			if err == nil {
				fmt.Printf("  -> VALID: consistency proof (%d hashes) shows the log only grew from %d to %d leaves\n", len(c.Path), old.Size, head.Size)
			} else {
				fmt.Println("  -> SPLIT VIEW / REWRITE DETECTED: today's log does not extend the one saved earlier")
				failed, keepOld = true, true
			}
		}
	} else {
		fmt.Println("\nno saved head for this server yet: saving this one for the next run")
	}

	// 2. One event: inclusion in today's tree, and the stored event still matches.
	if *stream != "" {
		var lf api.V2Leaf
		must(get(fmt.Sprintf("/v2/leaf?stream_id=%s&seq_no=%d", url.QueryEscape(*stream), *seq), &lf))
		leaf := mustHash(lf.LeafHash)
		fmt.Printf("\nevent:   %s #%d -> leaf %d\n", *stream, *seq, lf.LeafIndex)
		if lf.LeafIndex >= head.Size {
			fmt.Println("  -> INVALID: leaf index beyond the head")
			failed = true
		} else {
			var inc api.V2Inclusion
			must(get(fmt.Sprintf("/v2/proof/inclusion?seq=%d&tree_size=%d", lf.LeafIndex, head.Size), &inc))
			if err := mmr.VerifyInclusion(lf.LeafIndex, head.Size, leaf, mustHashes(inc.Path), root); err == nil {
				fmt.Printf("  -> VALID: inclusion proof (%d hashes) puts leaf %d under root %s...\n", len(inc.Path), lf.LeafIndex, head.Root[:16])
			} else {
				fmt.Println("  -> INVALID: inclusion proof does not verify")
				failed = true
			}
		}
		switch {
		case !lf.EventPresent:
			fmt.Println("  -> event no longer in the database (deleted); its leaf remains in the append-only tree")
		case mmr.LeafHash(lf.LeafIndex, lf.Canonical) == leaf:
			fmt.Println("  -> VALID: the event as stored today hashes to its leaf (recomputed here, BLAKE3)")
		default:
			fmt.Println("  -> TAMPERED: the event as stored today does NOT hash to the leaf committed in the tree")
			failed = true
		}
	}

	if !keepOld {
		must(saveHead(savedHead{URL: *base, Size: head.Size, Root: head.Root, SavedAt: time.Now().Format(time.RFC3339)}))
		fmt.Printf("\nsaved head to %s\n", *state)
	} else {
		fmt.Printf("\nkept the previous head in %s as evidence\n", *state)
	}
	if failed {
		fmt.Println("RESULT: FAILED")
		os.Exit(1)
	}
	fmt.Println("RESULT: ALL CHECKS VALID")
}

func get(path string, out any) error {
	req, err := http.NewRequest("GET", *base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+*key)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s: %s", path, resp.Status, body)
	}
	return json.Unmarshal(body, out)
}

func loadHead() (savedHead, error) {
	var h savedHead
	b, err := os.ReadFile(*state)
	if err != nil {
		return h, err
	}
	err = json.Unmarshal(b, &h)
	return h, err
}

func saveHead(h savedHead) error {
	b, _ := json.MarshalIndent(h, "", "  ")
	return os.WriteFile(*state, b, 0o644)
}

func mustHash(s string) mmr.Hash {
	var h mmr.Hash
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(h) {
		must(errors.New("server sent a malformed hash: " + s))
	}
	copy(h[:], b)
	return h
}

func mustHashes(ss []string) []mmr.Hash {
	out := make([]mmr.Hash, len(ss))
	for i, s := range ss {
		out[i] = mustHash(s)
	}
	return out
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "mmr-audit:", err)
		os.Exit(2)
	}
}
