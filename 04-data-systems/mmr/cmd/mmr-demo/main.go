// Command mmr-demo shows LogSentinel v2 Module I, milestone 1, working: a
// from-scratch BLAKE3 Merkle Mountain Range with inclusion and consistency
// proofs.
//
//	go run ./cmd/mmr-demo            # walkthrough + 1,000,000-leaf run
//	go run ./cmd/mmr-demo -n 100000  # smaller scale run
package main

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"time"

	"mmr"
	"mmr/blake3"
)

var failed bool

func check(ok bool, valid, invalid string) {
	if ok {
		fmt.Println("  ->", valid)
	} else {
		fmt.Println("  ->", invalid)
	}
}

// expect records a failure when a check does not come out as the demo says.
func expect(cond bool, what string) {
	if !cond {
		failed = true
		fmt.Println("  !! UNEXPECTED:", what)
	}
}

func short(h mmr.Hash) string { return h.String()[:16] + "..." }

func banner(s string) { fmt.Printf("\n%s\n%s\n", s, strings.Repeat("=", len(s))) }

func main() {
	n := flag.Int("n", 1_000_000, "leaves in the scale run")
	diskFor := flag.Duration("disk", 3*time.Second, "length of each real-disk run")
	flag.Parse()

	banner("LogSentinel v2 - Module I (milestone 1): Merkle Mountain Range + proofs")
	fmt.Println("leaf hash  = BLAKE3(0x00 || index || event bytes)")
	fmt.Println("node hash  = BLAKE3(0x01 || height || left || right)")
	e := blake3.Sum256(nil)
	fmt.Printf("BLAKE3 written from scratch; BLAKE3(\"\") = %x (official value)\n", e[:8])

	events := []string{
		`{"actor":"alice","action":"auth.login","result":"ok"}`,
		`{"actor":"bob","action":"auth.login","result":"fail"}`,
		`{"actor":"bob","action":"auth.login","result":"fail"}`,
		`{"actor":"bob","action":"auth.login","result":"ok"}`,
		`{"actor":"bob","action":"iam.role.grant","role":"admin"}`,
		`{"actor":"bob","action":"data.export","table":"customers"}`,
		`{"actor":"alice","action":"auth.logout"}`,
	}

	// 1. Build
	banner("1. Appending 7 events (peaks = the 'mountains')")
	tree := mmr.NewMemTree()
	leaves := make([]mmr.Hash, len(events))
	for i, ev := range events {
		leaves[i] = mmr.LeafHash(uint64(i), []byte(ev))
		tree.AppendLeaf(leaves[i])
		root, _ := mmr.Root(tree, tree.Leaves())
		fmt.Printf("event %d  leaves=%d  peaks=%-22s root=%s\n", i, tree.Leaves(), peakSizes(tree.Leaves()), short(root))
	}

	// 2. Inclusion
	banner("2. Inclusion proof: is event 5 (data.export) in the log of size 7?")
	root7, _ := mmr.Root(tree, 7)
	proof, _ := mmr.InclusionProof(tree, 5, 7)
	fmt.Printf("proof = %d hashes (log2 of 7, rounded up, is 3):\n", len(proof))
	for i, h := range proof {
		fmt.Printf("  sibling %d: %s\n", i+1, short(h))
	}
	err := mmr.VerifyInclusion(5, 7, leaves[5], proof, root7)
	check(err == nil, "VALID: the auditor recomputed the root from 1 event + 3 hashes", "INVALID")
	expect(err == nil, "honest inclusion proof rejected")

	fmt.Println("now the database row is edited: customers -> invoices")
	forged := mmr.LeafHash(5, []byte(strings.Replace(events[5], "customers", "invoices", 1)))
	err = mmr.VerifyInclusion(5, 7, forged, proof, root7)
	check(err == nil, "VALID", "INVALID: the edited event does not match the published root (tampering detected)")
	expect(err != nil, "edited event accepted")

	// 3. Consistency
	banner("3. Consistency proof: did the log only grow from size 4 to size 7?")
	root4, _ := mmr.Root(tree, 4)
	cproof, _ := mmr.ConsistencyProof(tree, 4, 7)
	fmt.Printf("auditor saved root(4) = %s earlier; now sees root(7) = %s\n", short(root4), short(root7))
	fmt.Printf("proof = %d hash(es): the saved root(4) itself is the left half of root(7)\n", len(cproof))
	err = mmr.VerifyConsistency(4, 7, root4, root7, cproof)
	check(err == nil, "VALID: size 7 is an append-only extension of size 4", "INVALID")
	expect(err == nil, "honest consistency proof rejected")

	fmt.Println("split view: the server showed auditor B a different event 3 (bob login 'ok' hidden as 'fail')")
	forkTree := mmr.NewMemTree()
	for i := 0; i < 4; i++ {
		ev := events[i]
		if i == 3 {
			ev = strings.Replace(ev, `"ok"`, `"fail"`, 1)
		}
		forkTree.AppendLeaf(mmr.LeafHash(uint64(i), []byte(ev)))
	}
	rootB4, _ := mmr.Root(forkTree, 4)
	fmt.Printf("auditor B saved root(4) = %s\n", short(rootB4))
	err = mmr.VerifyConsistency(4, 7, rootB4, root7, cproof)
	check(err == nil, "VALID", "INVALID: B's history is not a prefix of today's log (split view / equivocation detected)")
	expect(err != nil, "split view not detected")

	// 4-5. Disk
	crashAndRot()
	realDisk(*diskFor)

	// 6. Scale
	banner(fmt.Sprintf("6. Scale in memory: %d leaves", *n))
	scale(*n)

	banner("Result")
	if failed {
		fmt.Println("SOME CHECKS FAILED")
		os.Exit(1)
	}
	fmt.Println("ALL CHECKS PASSED")
}

// peakSizes lists the perfect subtrees of a log of n leaves, e.g. "[4 2 1]".
func peakSizes(n uint64) string {
	var parts []string
	for b := 63; b >= 0; b-- {
		if n&(1<<b) != 0 {
			parts = append(parts, fmt.Sprint(uint64(1)<<b))
		}
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func scale(n int) {
	rng := rand.New(rand.NewPCG(1, 2))
	payload := make([]byte, 200)
	tree := mmr.NewMemTree()
	leaves := make([]mmr.Hash, n)
	start := time.Now()
	for i := range leaves {
		payload[i%200] = byte(rng.Uint32())
		leaves[i] = mmr.LeafHash(uint64(i), payload)
		tree.AppendLeaf(leaves[i])
	}
	el := time.Since(start)
	fmt.Printf("append: %v  (%.0f events/s, 200-byte events)\n", el.Round(time.Millisecond), float64(n)/el.Seconds())

	const samples = 10_000
	var incl, cons time.Duration
	maxI, maxC, bad := 0, 0, 0
	for i := 0; i < samples; i++ {
		size := 1 + rng.Uint64N(uint64(n))
		idx := rng.Uint64N(size)
		t0 := time.Now()
		p, _ := mmr.InclusionProof(tree, idx, size)
		incl += time.Since(t0)
		root, _ := mmr.Root(tree, size)
		if mmr.VerifyInclusion(idx, size, leaves[idx], p, root) != nil {
			bad++
		}
		maxI = max(maxI, len(p))

		m := 1 + rng.Uint64N(size)
		t0 = time.Now()
		c, _ := mmr.ConsistencyProof(tree, m, size)
		cons += time.Since(t0)
		rm, _ := mmr.Root(tree, m)
		if mmr.VerifyConsistency(m, size, rm, root, c) != nil {
			bad++
		}
		maxC = max(maxC, len(c))
	}
	fmt.Printf("inclusion proofs:   %d random, %.1f us to build each, longest %d hashes\n", samples, float64(incl.Nanoseconds())/samples/1000, maxI)
	fmt.Printf("consistency proofs: %d random, %.1f us to build each, longest %d hashes\n", samples, float64(cons.Nanoseconds())/samples/1000, maxC)
	fmt.Printf("verification: %d of %d proofs failed\n", bad, 2*samples)
	expect(bad == 0, "a valid proof failed verification")
}
