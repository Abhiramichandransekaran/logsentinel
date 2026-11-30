# Module I, Milestone 1: BLAKE3 + MMR + Proofs Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A from-scratch BLAKE3 and an in-memory Merkle Mountain Range with RFC 9162-shaped roots, inclusion proofs and consistency proofs, plus standalone verifiers and a screenshot demo.

**Architecture:** New Go module `04-data-systems/mmr`. Package `mmr/blake3` is the hash. Package `mmr` holds the hash rules, MMR position math, an in-memory node store (`MemTree`), proof generation over a `NodeReader` interface (milestone 2 swaps in the disk store), and verifiers that need only proof + leaf + root.

**Tech Stack:** Go 1.27.4, standard library only.

**Spec:** `docs/superpowers/specs/2026-11-30-module-i-mmr-storage-design.md` (sections "Hashing", "RFC 9162", "Tree math and proofs", "Verification").

## Global Constraints

- Module path `mmr`, directory `04-data-systems/mmr`, `go 1.27.4` in `go.mod`, no `require` lines (standard library only).
- `H_leaf = BLAKE3(0x00 || p || data)`, p = leaf index, 8 bytes big-endian.
- `H_node = BLAKE3(0x01 || height || left || right)`, height = 1 byte = ⌈log2 s⌉ for a node covering s leaves.
- Empty-log root = BLAKE3 of the empty string.
- Tree shape and proof definitions: RFC 9162 §2.1 (MTH, PATH, PROOF/SUBPROOF), with the hashes above.
- Proof generation: O(log N) node reads; verification: needs no store.
- No commits (user instruction); work stays uncommitted on `main`.
- Run `go` commands from `04-data-systems/mmr`.

## Review Focus

1. A one-leaf tree: root = the leaf hash, inclusion proof empty. Test in Task 3: `TestInclusionSingleLeaf`.
2. Sizes that are exact powers of two (one peak) and the last leaf of any size. Covered by the all-pairs sweep in Task 3 (`TestInclusionAllPairsSmall`, sizes 1..128 include 1, 2, 4, …, 128 and index size-1).
3. Consistency with m == n (empty proof) and m == 1. Test in Task 4: `TestConsistencyEdgeSizes`.
4. Out-of-range requests (index ≥ size, size > leaves, m == 0, m > n) return `ErrRange`, never panic. Tests in Task 3 `TestInclusionRangeErrors` and Task 4 `TestConsistencyRangeErrors`.
5. Proofs with too few or too many elements return `ErrInvalidProof`, never panic. Tests in Task 3 `TestVerifyInclusionRejectsTampering` and Task 4 `TestVerifyConsistencyRejectsTampering`.

---

### Task 1: Module scaffold and BLAKE3

**Files:**
- Create: `04-data-systems/mmr/go.mod`
- Create: `04-data-systems/mmr/blake3/blake3.go`
- Create: `04-data-systems/mmr/blake3/blake3_test.go`
- Create: `04-data-systems/mmr/blake3/testdata/test_vectors.json` (official vectors)

**Interfaces:**
- Produces: `func Sum256(data []byte) [32]byte`; `type Hasher`; `func New() *Hasher`; `func (h *Hasher) Write(p []byte) (int, error)` (never errors); `func (h *Hasher) Sum256() [32]byte` (does not change state); `func (h *Hasher) Reset()`.

- [ ] **Step 1: Fetch the vectors** `curl -fsSL https://raw.githubusercontent.com/BLAKE3-team/BLAKE3/master/test_vectors/test_vectors.json -o blake3/testdata/test_vectors.json`. Expected: a JSON object with a `cases` array of `{input_len, hash, keyed_hash, derive_key}`. Input bytes are `i % 251`.
- [ ] **Step 2: Write the failing tests.**
  - `TestKnownDigests`: `Sum256(nil)` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262`; `Sum256([]byte("abc"))` = `6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85`.
  - `TestOfficialVectors`: for every case, `hex(Sum256(input))` equals the first 64 hex characters of `hash` (the default output is the prefix of the extended output).
  - `TestStreamingMatchesOneShot`: for each vector input, write it in random chunk sizes (1..2000, seeded) and compare `Sum256()` with `Sum256(input)`; `Sum256()` twice in a row returns the same value; after `Reset()` an empty hasher equals `Sum256(nil)`.
- [ ] **Step 3: Run** `go test ./blake3/ -v`. Expected: FAIL (undefined: Sum256).
- [ ] **Step 4: Implement** BLAKE3 hash mode (no keyed / derive-key modes) following the BLAKE3 paper's reference structure: IV = SHA-256 IV; message permutation `[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8]`; 7 rounds of G (rotations 16, 12, 8, 7); flags CHUNK_START=1, CHUNK_END=2, PARENT=4, ROOT=8; 1024-byte chunks of 64-byte blocks, little-endian words; chaining-value stack merged by the trailing zero bits of the chunk count; ROOT flag only on the final compression. Buffer the last block so CHUNK_END/ROOT are applied to it.
- [ ] **Step 5: Run** `go test ./blake3/ -v`. Expected: PASS.

### Task 2: Hash rules, MMR positions, in-memory tree, roots

**Files:**
- Create: `04-data-systems/mmr/hash.go`, `04-data-systems/mmr/tree.go`
- Test: `04-data-systems/mmr/tree_test.go`, `04-data-systems/mmr/reference_test.go` (brute-force RFC 9162 MTH, test-only)

**Interfaces:**
- Consumes: `blake3.Sum256`, `blake3.New`.
- Produces:
  - `type Hash [32]byte` with `func (h Hash) String() string` (hex)
  - `func LeafHash(index uint64, data []byte) Hash`; `func NodeHash(height uint8, left, right Hash) Hash`; `func EmptyRoot() Hash`
  - `func heightFor(size uint64) uint8` (⌈log2 size⌉, 0 for size 1)
  - `func LeafPos(i uint64) uint64` (= 2i − popcount(i)); `func NodeCount(leaves uint64) uint64` (= 2·leaves − popcount(leaves))
  - `type NodeReader interface { Node(pos uint64) (Hash, error); Leaves() uint64 }`
  - `type MemTree struct`; `func NewMemTree() *MemTree`; `func (t *MemTree) AppendLeaf(h Hash) uint64` (returns leaf index); `Node`, `Leaves` (implements `NodeReader`)
  - `func Root(r NodeReader, size uint64) (Hash, error)`
  - `var ErrRange = errors.New("mmr: index or size out of range")`
  - test-only: `func refMTH(leaves []Hash) Hash` (RFC 9162 recursion with `NodeHash(heightFor(len), …)`; one leaf → that leaf; empty → `EmptyRoot()`), `func randomLeaves(rng, n) []Hash`

- [ ] **Step 1: Write the failing tests.**
  - `TestHashRules`: `LeafHash(5, d)` equals `blake3.Sum256(0x00 ‖ 00 00 00 00 00 00 00 05 ‖ d)`; `NodeHash(3, l, r)` equals `blake3.Sum256(0x01 ‖ 0x03 ‖ l ‖ r)`; `LeafHash(0, l‖r)` ≠ `NodeHash(0, l, r)` (domain separation); `EmptyRoot()` = `blake3.Sum256(nil)`.
  - `TestHeightFor`: 1→0, 2→1, 3→2, 4→2, 5→3, 8→3, 9→4, 1<<40→40.
  - `TestLeafPosAndNodeCount`: leaf positions 0,1,3,4,7,8,10,11,15 for leaves 0..8; `NodeCount` 1,3,4,7,8,10,11,15 for 1..8 leaves; after appending n leaves to a `MemTree`, its node count equals `NodeCount(n)` for n = 1..1000.
  - `TestRootMatchesReference`: for 30 seeds, append 300 random leaves; after each append, `Root(t, size)` equals `refMTH(leaves[:size])`, and for every earlier size s, `Root(t, s)` still equals `refMTH(leaves[:s])` (history is preserved; check all s at sizes 50, 150, 300).
  - `TestRootRange`: `Root(t, 0)` = `EmptyRoot()`; `Root(t, t.Leaves()+1)` returns `ErrRange`.
- [ ] **Step 2: Run** `go test . -run 'Hash|Height|LeafPos|Root' -v`. Expected: FAIL (undefined).
- [ ] **Step 3: Implement.** `MemTree` keeps `[]Hash` in MMR post-order: append the leaf, then while the new leaf index has trailing one bits, append `NodeHash(h, left, right)` for h = 1, 2, …. The root of the perfect subtree over leaves `[off, off+2^h)` is at `LeafPos(off+2^h−1) + h`. `Root(r, n)`: decompose n into peaks from the highest bit, then join right to left: `acc = NodeHash(heightFor(sizeOfJoinedRange), peak, acc)`.
- [ ] **Step 4: Run** `go test . -v`. Expected: PASS.

### Task 3: Inclusion proofs

**Files:**
- Create: `04-data-systems/mmr/proof.go`
- Test: `04-data-systems/mmr/proof_test.go`

**Interfaces:**
- Consumes: `NodeReader`, `NodeHash`, `heightFor`, `LeafPos`, `ErrRange` (Task 2).
- Produces:
  - `func InclusionProof(r NodeReader, index, size uint64) ([]Hash, error)` (RFC 9162 PATH order: deepest sibling first)
  - `func VerifyInclusion(index, size uint64, leaf Hash, proof []Hash, root Hash) error`
  - `var ErrInvalidProof = errors.New("mmr: proof does not verify")`
  - internal: `func subtreeHash(r NodeReader, lo, hi, n uint64, memo map[uint64]Hash) (Hash, error)` (stored node when `[lo,hi)` is a perfect aligned range; otherwise the RFC split, memoising suffixes `[lo, n)`)
  - test-only: `func refPATH(m int, leaves []Hash) []Hash`; `type countingReader` (wraps a `NodeReader`, counts `Node` calls)

- [ ] **Step 1: Write the failing tests.**
  - `TestInclusionSingleLeaf`: one leaf: proof is empty and verifies against `Root(t,1)` which equals the leaf hash.
  - `TestInclusionAllPairsSmall`: 128 random leaves; for every size 1..128 and every index < size: proof equals `refPATH(index, leaves[:size])` element by element, `len(proof) <= heightFor(size)`, and `VerifyInclusion` against `refMTH(leaves[:size])` returns nil.
  - `TestInclusionRandomLarge`: 5,000 leaves; 2,000 random (index, size) pairs verify.
  - `TestInclusionReadsAreLogarithmic`: 100,000 leaves; for 500 random pairs the `countingReader` sees at most `2*heightFor(size)+2` node reads per proof.
  - `TestVerifyInclusionRejectsTampering`: for a valid (index=37, size=100) proof: flipping any bit of any element, using another leaf, index±1, size±1, another root, dropping the last element, appending an extra element → each returns `ErrInvalidProof` (no panic).
  - `TestInclusionRangeErrors`: index ≥ size, size > leaves, size 0 → `ErrRange`.
- [ ] **Step 2: Run** `go test . -run Inclusion -v`. Expected: FAIL (undefined: InclusionProof).
- [ ] **Step 3: Implement.** Generation follows PATH(m, D[n]) (k = largest power of two < n). Verification mirrors it recursively, consuming the proof from the end (the last element is the top-level sibling), computing `NodeHash(heightFor(hi−lo), left, right)` at each level; a proof that runs out early or has elements left over is `ErrInvalidProof`. Verification uses no store.
- [ ] **Step 4: Run** `go test . -v`. Expected: PASS.

### Task 4: Consistency proofs

**Files:**
- Modify: `04-data-systems/mmr/proof.go`
- Test: `04-data-systems/mmr/consistency_test.go`

**Interfaces:**
- Consumes: `subtreeHash`, `ErrRange`, `ErrInvalidProof` (Task 3).
- Produces:
  - `func ConsistencyProof(r NodeReader, m, n uint64) ([]Hash, error)` (RFC 9162 PROOF = SUBPROOF(m, D[n], true); m == n → empty)
  - `func VerifyConsistency(m, n uint64, rootM, rootN Hash, proof []Hash) error`
  - test-only: `func refPROOF(m int, leaves []Hash) []Hash`

- [ ] **Step 1: Write the failing tests.**
  - `TestConsistencyEdgeSizes`: m == n → empty proof that verifies only when `rootM == rootN`; m = 1 for n = 1..64 verifies.
  - `TestConsistencyAllPairsSmall`: 96 random leaves; every 1 ≤ m ≤ n ≤ 96: proof equals `refPROOF(m, leaves[:n])`, `len(proof) <= heightFor(n)+1`, and verifies with `refMTH(leaves[:m])`, `refMTH(leaves[:n])`.
  - `TestConsistencyRandomLarge`: 5,000 leaves, 2,000 random pairs verify.
  - `TestConsistencyDetectsSplitView`: two trees sharing the first 40 leaves, then diverging at leaf 40 (equivocation); for m = 50 from tree B and n = 80 from tree A, `VerifyConsistency` with B's root at 50 and A's proof/root fails; with A's own root at 50 it passes.
  - `TestVerifyConsistencyRejectsTampering`: for (m=37, n=100): any flipped bit in any element, swapped roots, m±1, n±1, a dropped or extra element → `ErrInvalidProof`.
  - `TestConsistencyRangeErrors`: m = 0, m > n, n > leaves → `ErrRange`.
- [ ] **Step 2: Run** `go test . -run Consistency -v`. Expected: FAIL (undefined: ConsistencyProof).
- [ ] **Step 3: Implement.** Generation follows SUBPROOF. Verification mirrors it recursively from the end of the proof, rebuilding both the old and the new subtree hash: at a `(m == n, b=true)` leaf of the recursion both are `rootM`; at `(m == n, b=false)` both are the popped element; `m ≤ k` keeps the old hash and joins the new one with the popped right sibling; `m > k` joins both with the popped left sibling (`heightFor(m)` for old, `heightFor(n)` for new). Accept only when the rebuilt old hash equals `rootM`, the new equals `rootN` and the proof is fully consumed.
- [ ] **Step 4: Run** `go test . -v`. Expected: PASS.

### Task 5: Demo, timing, docs

**Files:**
- Create: `04-data-systems/mmr/cmd/mmr-demo/main.go`
- Test: `04-data-systems/mmr/bench_test.go`
- Modify: `README.md` (new section "v2 Module I (milestone 1)"; `mmr` row in "Proof it works")

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the timing test** `TestMillionLeaves` (skipped with `-short`): append 1,000,000 leaves (`LeafHash` of 200-byte payloads), then 10,000 random inclusion proofs and 10,000 random consistency proofs, all verified. Log append rate, proof time, proof sizes; assert every proof verifies and max inclusion proof length ≤ 20. Plus `BenchmarkLeafHash200B`, `BenchmarkInclusionProof1M`.
- [ ] **Step 2: Run** `go test . -run Million -v`. Expected: PASS (it only uses existing APIs; this is a measurement, not a RED step).
- [ ] **Step 3: Write `cmd/mmr-demo`** printing four sections, exit code 1 if any check fails:
  1. Build: 7 events, show peaks (positions, heights) and the root after each append.
  2. Inclusion: proof for event 5 in size 7, each step of the recomputation, VALID; then a one-byte change to the event → INVALID.
  3. Consistency: size 4 → 7 VALID; a forked history (different event 3) → INVALID, labelled "split view detected".
  4. Scale: 1,000,000 leaves: append time, proof size and time, all sampled proofs VALID.
- [ ] **Step 4: Run** `go vet ./... && go test ./... && go run ./cmd/mmr-demo`. Expected: tests PASS, demo ends `ALL CHECKS PASSED`, exit 0.
- [ ] **Step 5: Docs.** README section: what milestone 1 delivers, hash rules, "RFC 9162-shaped, not byte-compatible", how to run the demo and tests, measured numbers from Steps 2 and 4 only.
