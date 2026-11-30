# Module IV: Out-of-Order Sliding Window Quantile & Peak Divergence (design)

Status: approved 2026-11-30. Source: *LogSentinel v2 Architectural Specification*, section 5.

## Intent

Replace the v1 "Part B" exercise (LeetCode 239, Sliding Window Maximum, a monotonic deque that
assumes in-order arrival) with the exact streaming statistic the v2 anomaly detector needs, for
events that arrive **out of order**.

## Problem (as specified)

Stream of N ≤ 10^6 tuples (t, v, id), arbitrary order; t, v ∈ [0, 10^9], id unique.
Parameters: window W, watermark lag L. After **each** arrival:

* `Wmax = max(t seen) − L`; active window = `[Wmax − W, Wmax]`
* report (1) max v, (2) lower median = the ⌊(m−1)/2⌋-th smallest v (0-based),
  (3) number of active events with v > 2 × median.

Limits: O(N log K) time, O(K) auxiliary space (K = max live events), no floating point,
1.5 s for 10^6 events.

## Goals / non-goals

* Goal: exact answers, streaming (online, no look-ahead), the complexity bounds above.
* Goal: `Retract(id)` removes an event wherever it is, O(log K).
* Non-goal: wiring into the live forensics engine or UI. v1 events carry a severity label, not a
  numeric risk score; that mapping belongs to Module III.
* Anti-goal: anything that needs all values up front (offline coordinate compression).

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| Order-statistic **treap** (random priorities, subtree sizes) | Short, named by the spec; O(log K) *expected* | Chosen at design time; **replaced during build** (see "Revision" below) |
| **Counted B-tree** (64 keys per node, child sizes) for scores + **min-heaps** for times | Strict worst-case O(log K); ~4 levels for 10^6 keys, so few cache misses | **Built** |
| AVL tree with subtree sizes | Strict worst-case O(log K); about twice the code | Not needed: B-tree is also strictly balanced |
| Two heaps + lazy deletion | Gives the median, cannot count v > 2×median in O(log K) | Rejected |
| Fenwick tree over compressed values | Needs every value in advance (offline), O(N) space | Rejected |

## Design

Each live event is in exactly one of two states:

```
arrive ─► PENDING (t > Wmax) ─► ACTIVE (Wmax−W ≤ t ≤ Wmax) ─► EXPIRED (t < Wmax−W): deleted
          late arrival with t < Wmax−W: dropped immediately (it can never become active)
```

`Wmax` only increases, so expiry is permanent and memory is O(K).

Two treaps share one implementation (generic over the key's ordering):

1. **Time index**, key (t, id): pending and active events. Advancing the watermark pops the
   smallest-t pending events into the active set, and the smallest-t active events out as expired.
2. **Value index**, key (v, id), ACTIVE events only, each node storing its subtree size:
   * max: rightmost node
   * k-th smallest: descend by subtree sizes
   * count(v > X) = m − rank(≤ X)

An `id → (t, v, state)` map makes `Retract(id)` an O(log K) delete from both indexes.
Each event is inserted, moved and deleted at most once: O(N log K) total.

## Decisions filled in by the builder (marked as calls, open to correction)

1. Both window edges inclusive, exactly as written.
2. Empty window → max = −1, median = −1, count = 0.
3. "Distinct id exceeding 2×median" = number of active events with v strictly greater than
   2 × median (ids are unique). Computed in int64 (2×10^9 fits).
4. An arrival whose id is still live (pending or active) is rejected with an error; ids of
   expired events are forgotten, because remembering every id ever seen would cost O(N) space.
   A retraction of an unknown id is a no-op.
5. Treap priorities come from a seeded PRNG, so runs are reproducible.

6. Scores outside [0, 10^9] are rejected with `ErrOutOfRange` (the spec's range); this lets a
   score and a slot number be packed into one `uint64` B-tree key.

## Revision during build (2026-11-30)

Measured with 10^6 events, limit 1.5 s:

| Version | Production shape (W = L = 5 min, 15% late) | Worst case (K = 10^6, random order) |
|---|---|---|
| Treap (time and score) | 1.03 s | 5.1 s: fails |
| Generic counted B-tree (time and score) | 0.73 s | 2.6 s: fails |
| B-tree for scores, heaps for time, packed keys | 0.42 s | 1.1–1.6 s: unreliable |
| + open-addressing id index | 0.37 s | 0.86–1.12 s: passes |

Profiles showed the cost was memory latency (a binary tree at 10^6 keys is ~28 cache-missing
levels per walk, four walks per arrival), then the id map. The time index only ever needs the
oldest event, so it became a pair of min-heaps with lazy deletion (rebuilt when stale entries
outnumber live ones, keeping O(K) memory). The final structure is:

* scores: counted B-tree over `score<<32 | slot`, worst-case O(log K);
* times: min-heaps (pending, active);
* ids: open-addressing (hash, slot) table, linear probing, backward-shift deletion.

## Verification

* Randomised cross-check against a brute-force sort-and-count oracle (many seeds, small and large
  W/L, heavy out-of-order, retractions).
* Edge cases: empty window, all-equal values, late and too-late arrivals, retraction of pending,
  active and unknown ids.
* Benchmark: 10^6 out-of-order events, under 1.5 s.

## Location

`03-backend/logsentinel/internal/algo/`: `btree.go` (counted B-tree), `quantile.go` (window
engine, time heaps, id index), tests alongside; `cmd/quantile-demo` (screenshot-friendly proof);
a README section "v2 Module IV".
