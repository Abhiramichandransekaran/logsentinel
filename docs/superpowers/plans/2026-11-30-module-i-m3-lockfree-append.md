# Module I, Milestone 3: Lock-Free Append Path Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Many goroutines append to the disk MMR at once without any shared lock: each reserves a contiguous leaf range with one atomic add, hashes and writes its leaves into a ring in parallel, and a single committer turns whatever is ready into one durable group commit and publishes the new tree head atomically.

**Architecture:** `mmr.Appender` wraps a `DiskTree`. A power-of-two ring of slots, each with an atomic sequence number (the Vyukov MPSC protocol): slot for ticket t is free when `seq == t`, ready when `seq == t+1`, and freed for the next lap with `seq = t + ringSize`. One committer goroutine is the only caller of `DiskTree.Append`. Waiting uses lock-free broadcast channels (an `atomic.Pointer[chan struct{}]` closed and replaced on each event). Readers use an atomic tree head. The pagestore read path loses its two shared mutexes (page cache, file table).

**Tech Stack:** Go 1.27.4 standard library (`sync/atomic`).

**Spec:** `docs/superpowers/specs/2026-11-30-module-i-mmr-storage-design.md` ("Lock-free append path"); v2 spec §2.1 "Lock-Free Batch Reservation", constraint "ZERO GLOBAL LOCKS".

## Global Constraints

- No `sync.Mutex`/`RWMutex` shared by all appenders or all readers. Allowed: per-stripe repair locks (pagestore), and locks inside the test-only `MemFS`.
- Reservation: `first := ticket.Add(n) - n` (fetch-and-add: wait-free, never retries). Deviation from the spec's "compare-and-swap" wording, documented.
- In-memory ring (not memory-mapped; decided in the design). Default ring size 16,384 slots, power of two.
- `Append` returns only after its whole range is durable (superblock synced). A batch larger than the ring, or one that the committer splits across group commits, is allowed; it is acknowledged when its last leaf is durable. A crash can leave a prefix of an unacknowledged batch committed (documented; milestone 4's catch-up covers it).
- Leaf hash = `LeafHash(index, event)` computed by the producer after reservation.
- After a failed commit the appender is failed: waiting and later `Append` calls return the error (wrapped `ErrBroken`); recovery = reopen.
- No commits (standing user instruction). Run `go` from `04-data-systems/mmr`. Race runs: `MSYS_NO_PATHCONV=1 docker run --rm -v "D:/logsentinel/04-data-systems/mmr:/src:ro" -v mmr-test-tmp:/work -e TMPDIR=/work -e GOFLAGS=-buildvcs=false -w /src golang:1.27 go test -race -count=1 ./...`.

## Review Focus

1. A batch bigger than the whole ring (producer must wait for its own earlier slots to be committed). Test in Task 3: `TestAppenderBatchLargerThanRing`.
2. `Close` while producers are mid-append: every reserved range is finished, nothing hangs. Test in Task 4: `TestAppenderCloseDrains`.
3. Disk failure while many producers wait: all of them return an error, none hangs, and none is told "ok" for leaves that are not durable. Test in Task 4: `TestAppenderFailureReleasesWaiters`.
4. Readers during appends always see a self-consistent head (size and root belong together). Test in Task 2: `TestHeadIsConsistentUnderAppends`.
5. Empty `Append` (no events) and refs too long: no ticket is consumed. Test in Task 3: `TestAppenderRejectsBadInputWithoutTicket`.

---

### Task 1: Lock-free pagestore read path

**Files:** Modify `pagestore/log.go`; Test `pagestore/log_test.go`

**Interfaces:**
- Produces (internal): page cache = `[]atomic.Pointer[cachedPage]` of `CachePages` entries, direct-mapped by `p % CachePages`, `cachedPage{p uint64; data []byte}`; file table = `atomic.Pointer[map[uint64]File]` per kind (copy-on-write when a segment file is first opened, under a writer-side mutex that readers never take); `writeRaw(p, page, markDirty bool)` — read-path repairs pass false and sync the segment themselves. The public API is unchanged.

- [ ] **Step 1: Failing test** `TestLogReadPathHasNoSharedMutex`: reflect over `Log`'s fields and fail if any field has type `sync.Mutex` or `sync.RWMutex` other than the documented `openMu` (writer-only file opening). Today `filesMu`/`cacheMu` exist → FAIL.
- [ ] **Step 2: Run** `go test ./pagestore/ -run NoSharedMutex -v` → FAIL.
- [ ] **Step 3: Implement** the cache and file table above; `openMu` serialises only the rare first open of a segment file, and readers check the atomic map first.
- [ ] **Step 4: Run** `go test ./pagestore/ -count=1` → all PASS (existing suite proves behaviour is unchanged). Add `BenchmarkParallelRecord` (`b.RunParallel`, random records of a 4,000-record log) and record ns/op at `-cpu 1,8`.

### Task 2: Atomic tree head

**Files:** Modify `disktree.go`; Test `disktree_test.go`

**Interfaces:**
- Produces: `type Head struct { Size uint64; Root Hash }`; `func (t *DiskTree) Head() Head` (one atomic load); `Leaves()` and `Root()` read from it. `Node` reads of positions below `NodeCount(Head().Size)` always succeed (nodes are published before the head).

- [ ] **Step 1: Failing test** `TestHeadIsConsistentUnderAppends`: a writer appends 200 batches; 4 reader goroutines loop `h := dt.Head(); r, err := Root(dt, h.Size)` and require `err == nil && r == h.Root`.
- [ ] **Step 2: Run** `go test . -run HeadIsConsistent -v` → FAIL (undefined: Head).
- [ ] **Step 3: Implement**: replace the separate `leaves`/`root` atomics with `atomic.Pointer[Head]`, stored after both logs are published.
- [ ] **Step 4: Run** `go test . -count=1` → PASS.

### Task 3: Appender core (tickets, ring, committer, group commit)

**Files:** Create `appender.go`; Test `appender_test.go`

**Interfaces:**
- Consumes: `DiskTree.Append`, `DiskTree.Head`, `LeafHash`, `ErrRefTooLong`, `ErrBroken`.
- Produces:
  - `type AppenderOptions struct { RingSize int /* power of two, default 16384 */; MaxBatch int /* leaves per group commit, default RingSize */ }`
  - `type Appender`; `func NewAppender(dt *DiskTree, opts AppenderOptions) (*Appender, error)` (starts the committer; first ticket = `dt.Leaves()`)
  - `func (a *Appender) Append(events, refs [][]byte) (first uint64, err error)` — refs nil or same length; ref ≤ 79 bytes; leaf i gets index `first+i` and hash `LeafHash(first+i, events[i])`; returns when durable
  - `type AppenderStats struct { Commits, Leaves uint64; LargestCommit int }`; `func (a *Appender) Stats() AppenderStats`
  - `var ErrClosed = errors.New("mmr: appender closed")`

- [ ] **Step 1: Failing tests** (`MemFS`, `SegmentPages: 32`):
  - `TestAppenderSingleProducer`: 50 appends of 1..100 events; returned `first` values are contiguous from 0; tree equals a `MemTree` fed `LeafHash(i, event_i)` in order (`sameTree`).
  - `TestAppenderConcurrentProducers`: 16 goroutines × 100 appends of 1..50 events; collect `(first, events)` per call; the ranges tile `[0, N)` exactly (no gap, no overlap); for every leaf `dt.Node(LeafPos(i)) == LeafHash(i, event_i)`; root equals a `MemTree` rebuilt in index order; `Stats().Commits < number of Append calls` (group commit happened); log commits and largest commit.
  - `TestAppenderBatchLargerThanRing`: `RingSize: 8`; 4 goroutines appending batches of 1..100 → all succeed, tiling holds.
  - `TestAppenderRejectsBadInputWithoutTicket`: `Append(nil, nil)` returns `(Head().Size, nil)` without a commit; a too-long ref → `ErrRefTooLong`; the next valid append gets `first == 0`.
- [ ] **Step 2: Run** `go test . -run Appender -v` → FAIL (undefined).
- [ ] **Step 3: Implement.** Slot = `{seq atomic.Uint64; leaf Hash; ref [79]byte; refLen uint8}`, initial `seq = index`. Producer: validate → reserve → for each leaf: wait until `slot.seq == t` (spin a few times, then wait on the "freed" broadcast), fill, `seq.Store(t+1)`, non-blocking send on `kick` (cap 1) → wait until durable ≥ end (broadcast) or failure. Committer: gather the contiguous ready run starting at `next` (up to `MaxBatch`), copy it out, free those slots (`seq = t + ring`), broadcast "freed", call `dt.Append`, then `durable.Store`, broadcast "committed"; when nothing is ready, block on `kick` or stop. Broadcast = swap in a new channel with `atomic.Pointer`, close the old one.
- [ ] **Step 4: Run** `go test . -count=1` → PASS.

### Task 4: Close, failure, crash recovery under concurrency

**Files:** Modify `appender.go`; Test `appender_test.go`

**Interfaces:**
- Produces: `func (a *Appender) Close() error` — rejects new appends (`ErrClosed`), waits for every reserved range to be committed (or failed), stops the committer; returns the failure if any. Active producers are counted (`atomic.Int64`) so Close cannot miss one that reserved concurrently.

- [ ] **Step 1: Failing tests:**
  - `TestAppenderCloseDrains`: 8 producers appending in loops; `Close` after 50 ms → every Append that returned nil is durable, every later Append returns `ErrClosed`, all goroutines exit, `Head().Size` equals the sum of successful appends.
  - `TestAppenderFailureReleasesWaiters`: `MemFS.CrashAfter(k)` while 8 producers append → every goroutine returns; producers that got nil have ranges below `Head().Size`; all others get an error wrapping `ErrBroken` or `pagestore.ErrCrashed`; a later `Append` fails.
  - `TestAppenderCrashRecoveryAcrossSeeds` (skipped with `-short`): 200 seeds; 8 producers; crash at a random op; `MemFS.Crash`; reopen → every acknowledged range is below the recovered size, the recovered tree equals a `MemTree` of the recovered prefix (leaf hashes taken from the producers' records), and a new `Appender` continues from there.
- [ ] **Step 2: Run** → FAIL (undefined: Close). **Step 3: Implement.** **Step 4: Run** `go test ./... -count=1` → PASS.

### Task 5: Race run, throughput, demo, docs

**Files:** Test `appender_test.go` (benchmark); Modify `cmd/mmr-demo/disk.go`, `README.md`

- [ ] **Step 1:** `BenchmarkAppenderOSFS` is not needed; instead the demo measures. Run the full suite with `-race` in Docker (command in Global Constraints) → PASS; also `go test -race -run Appender -count=20 .` there to shake out interleavings → PASS.
- [ ] **Step 2:** Demo section "5. Real disk" becomes "lock-free group commit on a real disk": 100,000 events of 10-event appends from 1, 4 and 16 producer goroutines; print events/s, number of durable commits and average leaves per commit for each, and VALID (root equals a single-threaded rebuild from the stored leaf hashes).
- [ ] **Step 3: Run** `go vet ./... && go test ./... && go run ./cmd/mmr-demo` → PASS, `ALL CHECKS PASSED`.
- [ ] **Step 4: Docs:** README milestone 3: the ring protocol in five lines, the fetch-and-add deviation, measured numbers only.
