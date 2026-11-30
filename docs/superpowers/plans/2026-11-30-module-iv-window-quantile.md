# Module IV: Out-of-Order Window Quantile Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A streaming engine that, after every out-of-order arrival, reports the exact max, lower median and count of scores above 2×median over the watermark window `[Wmax−W, Wmax]`.

**Architecture:** One generic order-statistic treap (`ostreap.go`) used twice by the window engine (`quantile.go`): a time index over pending+active events and a value index over active events. Events move PENDING → ACTIVE → deleted as the watermark advances; an id map makes retraction O(log K).

**Tech Stack:** Go 1.27 standard library only (`math/rand/v2` for seeded priorities). Package `logsentinel/internal/algo`.

**Spec:** `docs/superpowers/specs/2026-11-30-module-iv-window-quantile-design.md`

## Global Constraints

- O(N log K) time, O(K) auxiliary space; N ≤ 10^6; 10^6 events in under 1.5 s.
- t, v ∈ [0, 10^9]; all arithmetic int64, no floating point anywhere.
- `Wmax = max(t seen) − L`; window `[Wmax − W, Wmax]`, both ends inclusive.
- Lower median = ⌊(m−1)/2⌋-th smallest (0-based). Above = count of active v with v > 2×median.
- Empty window → `Max = -1, Median = -1, Above = 0`.
- No third-party modules; nothing in `go.mod` changes.
- Run every `go` command from `03-backend/logsentinel`.

## Review Focus

1. Many events sharing one timestamp or one score: ties must not be lost or double-counted (keys carry a serial tie-breaker). Test in Task 2: `TestWindowTies`.
2. An event exactly at `Wmax−W` or exactly at `Wmax` is active; one unit outside is not. Test in Task 2: `TestWindowBoundaries`.
3. A far-future event jumps the watermark and must expire everything older in one call. Test in Task 2: `TestWindowWatermarkJump`.
4. `L` larger than every t (negative watermark) and `W = 0` (single-instant window) must still work. Test in Task 2: `TestWindowDegenerateParams`.
5. Retracting the event that set `max(t seen)` does not move the watermark back. Test in Task 3: `TestRetractDoesNotRewindWatermark`.

---

### Task 1: Order-statistic treap

**Files:**
- Create: `03-backend/logsentinel/internal/algo/ostreap.go`
- Test: `03-backend/logsentinel/internal/algo/ostreap_test.go`

**Interfaces:**
- Produces:
  - `type Treap[K any] struct` with `func NewTreap[K any](cmp func(a, b K) int, seed uint64) *Treap[K]`
  - `func (t *Treap[K]) Insert(k K)`; `func (t *Treap[K]) Delete(k K) bool`
  - `func (t *Treap[K]) Len() int`
  - `func (t *Treap[K]) Min() (K, bool)`; `func (t *Treap[K]) Max() (K, bool)`
  - `func (t *Treap[K]) Kth(i int) (K, bool)` (0-based i-th smallest)
  - `func (t *Treap[K]) Rank(k K) int` (number of keys strictly less than k)
- Keys are assumed distinct under `cmp` (callers add a tie-breaker).

- [ ] **Step 1: Write the failing tests** `TestTreapAgainstSortedSlice`: for seeds 1..50, run 2,000 random ops (insert a fresh int, delete a random present int, delete an absent int → `false`) against a sorted `[]int` oracle; after every op assert `Len`, `Min`, `Max`, `Kth(i)` for every i, and `Rank(x)` for random x (present and absent) all match the oracle. `TestTreapEmpty`: `Min`, `Max`, `Kth(0)` return `ok == false`, `Rank(5) == 0`, `Delete(5) == false`.
- [ ] **Step 2: Run** `go test ./internal/algo/ -run Treap -v`. Expected: FAIL (undefined: NewTreap).
- [ ] **Step 3: Implement** in `ostreap.go`: nodes hold key, `uint64` priority from `rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))`, left/right and subtree `size`. Insert and delete by split/merge (iterative or recursive; depth is O(log K) expected). `Kth` and `Rank` descend using child sizes.
- [ ] **Step 4: Run** `go test ./internal/algo/ -run Treap -v`. Expected: PASS.
- [ ] **Step 5: Commit** `git add internal/algo/ostreap.go internal/algo/ostreap_test.go && git commit -m "algo: order-statistic treap"`

### Task 2: Window engine (arrivals)

**Files:**
- Create: `03-backend/logsentinel/internal/algo/quantile.go`
- Test: `03-backend/logsentinel/internal/algo/quantile_test.go`

**Interfaces:**
- Consumes: `Treap[K]` from Task 1.
- Produces:
  - `type WindowStats struct { Max, Median int64; Above, Active int }`
  - `type QuantileWindow struct` with `func NewQuantileWindow(w, lag int64, seed uint64) *QuantileWindow`
  - `func (q *QuantileWindow) Add(t, v int64, id string) (WindowStats, error)`: returns `ErrDuplicateID` for an id that is still live (pending or active).
  - `func (q *QuantileWindow) Stats() WindowStats`
  - `var ErrDuplicateID = errors.New("algo: duplicate event id")`
  - `func bruteWindowStats(evs []qEvent, w, lag int64) WindowStats` (test-only oracle in `quantile_test.go`; `qEvent{t, v int64; id string}`)

- [ ] **Step 1: Write the failing tests** with a brute-force oracle that, after each arrival, filters all events seen so far into `[maxT−L−W, maxT−L]`, sorts by v, and computes the stats under the Global Constraints rules.
  - `TestWindowExampleFromSpecDoc`: W=10, L=0, arrivals (5,40,"a"), (12,10,"b"), (3,90,"c") → `{40,40,0,1}`, `{40,10,1,2}`, `{90,40,1,3}`.
  - `TestWindowAgainstBruteForce`: seeds 1..200; N=300; t uniform in [0,5000], arrivals shuffled so up to 100% are out of order; W ∈ {0, 50, 1000}; L ∈ {0, 30, 400}; v ∈ [0, 10^9]; assert every per-arrival `WindowStats` equals the oracle.
  - `TestWindowTies`: 50 events all with t=100 and v=7, W=0, L=0 → after the last: `{7,7,0,50}`.
  - `TestWindowBoundaries`: W=10, L=0, add (20,1,"x") then (10,2,"lo") and (9,3,"out") → "lo" active, "out" dropped; `Active == 2`.
  - `TestWindowWatermarkJump`: 1,000 events with t in [0,999], then (10^9, 5, "far") with W=10, L=0 → `{5,5,0,1}`, and internal live count (`q.live()` test helper returning the id-map size) == 1.
  - `TestWindowDegenerateParams`: L=10^9 with t ≤ 1000 → every stats is the empty value `{-1,-1,0,0}`; W=0 → only events with t == Wmax count.
  - `TestWindowDuplicateID`: second `Add` with the same id returns `ErrDuplicateID` and stats are unchanged.
- [ ] **Step 2: Run** `go test ./internal/algo/ -run Window -v`. Expected: FAIL (undefined: NewQuantileWindow).
- [ ] **Step 3: Implement** in `quantile.go`. Keys: `timeKey{t int64; serial uint64}` and `valKey{v int64; serial uint64}`, serial assigned per arrival. State: time treap over PENDING (t > Wmax), time treap over ACTIVE, value treap over ACTIVE, and `map[string]*entry` for live (pending or active) events. Duplicate detection checks this live map only; an id is removed from it when its event expires or is dropped, which keeps space O(K). State this in the type's doc comment. On `Add`: reject duplicate live id; update `maxT`; drop the event if `t < Wmax−W`; otherwise insert into PENDING or ACTIVE; then move PENDING minimums with t ≤ Wmax into ACTIVE and delete ACTIVE minimums with t < Wmax−W (from both indexes and the id map). Stats: `Max` = value-treap max; `Median` = `Kth((m-1)/2)`; `Above = m − Rank(valKey{2*Median + 1, 0})`.
- [ ] **Step 4: Run** `go test ./internal/algo/ -run Window -v`. Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "algo: out-of-order sliding window quantile engine"` (both files).

> Note for Task 2, Step 3: the duplicate-id rule is "live ids only", because remembering every id ever seen would be O(N) space and break the O(K) bound. `TestWindowDuplicateID` uses a live id.

### Task 3: Retractions

**Files:**
- Modify: `03-backend/logsentinel/internal/algo/quantile.go`
- Test: `03-backend/logsentinel/internal/algo/quantile_test.go`

**Interfaces:**
- Produces: `func (q *QuantileWindow) Retract(id string) (WindowStats, bool)`. `false` = id not live (no-op).

- [ ] **Step 1: Write the failing tests.**
  - `TestRetractActivePendingUnknown`: W=100, L=50; add (100,10,"a"), (120,20,"b"), (200,30,"c") → Wmax=150, "a","b" active, "c" pending. `Retract("b")` → `(stats{10,10,0,1}, true)`; `Retract("c")` → `true` and "c" never becomes active after adding (300,1,"d"); `Retract("zzz")` → `false`.
  - `TestRetractDoesNotRewindWatermark`: W=10, L=0; add (5,1,"a"), (50,2,"b"); `Retract("b")` → `Active == 0` (Wmax stays 50, so "a" stays expired).
  - Extend `TestWindowAgainstBruteForce` with a variant `TestWindowRetractAgainstBruteForce`: 20% of ops retract a random previously added id; the oracle removes it from its list.
- [ ] **Step 2: Run** `go test ./internal/algo/ -run "Retract|Window" -v`. Expected: FAIL (undefined: Retract).
- [ ] **Step 3: Implement** `Retract`: look up the live entry, delete it from whichever indexes its state uses, delete from the id map. Watermark unchanged.
- [ ] **Step 4: Run** `go test ./internal/algo/ -v`. Expected: PASS (all algo tests, old and new).
- [ ] **Step 5: Commit** `git commit -m "algo: retraction for quantile window"`.

### Task 4: Performance proof, batch signature, docs

**Files:**
- Modify: `03-backend/logsentinel/internal/algo/leetcode.go` (header list + batch function)
- Modify: `03-backend/logsentinel/internal/algo/quantile_test.go`
- Modify: `README.md` (section "Proof it works", `algo` row, and a new short "Module IV" subsection)

**Interfaces:**
- Produces: `func slidingWindowQuantile(ts, vs []int64, ids []string, w, lag int64) []WindowStats` in `leetcode.go` (the "as submitted" form; panics on mismatched lengths).

- [ ] **Step 1: Write the failing tests.**
  - `TestQuantileMillionUnderLimit` (skipped with `-short`): 10^6 events, t uniform in [0,10^9], 15% delivered up to 900,000 ms late (out of order), v uniform in [0,10^9], W=300,000, L=300,000; call `slidingWindowQuantile`; assert elapsed < 1.5 s and `len(out) == 10^6`. Log elapsed and peak active count.
  - `BenchmarkQuantileWindowAdd`: `b.N` arrivals with the same distribution; report ns/op.
- [ ] **Step 2: Run** `go test ./internal/algo/ -run Million -v`. Expected: FAIL (undefined: slidingWindowQuantile).
- [ ] **Step 3: Implement** `slidingWindowQuantile` (loop over `Add`, seed 1) and add the line `Module IV  Out-of-order window quantile -> dual order-statistic treaps, O(N log K)` to the `leetcode.go` header. If the timing assertion fails, profile with `-cpuprofile` before changing structure; first suspects are allocation per node (switch to a slice-backed node pool) and the string-keyed map.
- [ ] **Step 4: Run** `go test ./internal/algo/ -v && go test ./internal/algo/ -run xxx -bench QuantileWindowAdd -benchmem`. Expected: PASS; record elapsed and ns/op.
- [ ] **Step 5: Docs.** Add to README: what Module IV computes, the window rule and empty-window values, complexity, and the measured numbers from Step 4 (only numbers actually measured).
- [ ] **Step 6: Full check** `go vet ./... && go test ./...` from `03-backend/logsentinel`. Expected: PASS (integration tests skip without `LS_TEST_DATABASE_URL`).
- [ ] **Step 7: Commit** `git commit -m "algo: Module IV batch form, 1e6 timing proof, docs"`.
