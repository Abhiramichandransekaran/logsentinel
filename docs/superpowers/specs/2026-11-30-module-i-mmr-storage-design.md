# Module I: Merkle Mountain Range storage engine (design)

Status: draft for approval, 2026-11-30. Source: *LogSentinel v2 Architectural Specification*,
section 2 (Challenge Module I). Scope option **B** chosen by the user: a from-scratch engine,
wired into the running app alongside v1.

## Intent

v1 proves integrity with one linear SHA-256 chain per stream. Verifying anything means re-hashing
the whole chain (O(N)), and nothing can be proven about one event without revealing the stream.
Module I adds an append-only **Merkle Mountain Range (MMR)** over every ingested event, so the app
can hand an auditor:

* an **inclusion proof**: event k is in the log of size n (O(log N) hashes), and
* a **consistency proof**: the log of size n is an append-only extension of the log of size m,
  which exposes a server that shows different histories to different auditors.

The storage layer under it must survive crashes (torn writes) and silent disk corruption
(bit rot) on its own.

## Goals

1. MMR engine written from scratch (no Merkle or database libraries), including BLAKE3.
2. Hashing exactly as specified, with domain separation:
   `H_leaf = BLAKE3(0x00 || p || canonical_event_bytes)`,
   `H_node = BLAKE3(0x01 || height || left || right)`.
3. Lock-free append path: concurrent producers reserve contiguous leaf ranges with an atomic
   ticket, write in parallel, and one committer publishes new peaks.
4. Page storage: 64 MiB segment files of 4096-byte pages; each page header carries a generation
   epoch, its starting MMR index and a CRC32C over header and payload; direct I/O where the OS
   supports it.
5. Recovery: on open, cut a torn tail back to the last committed peak; repair bit rot in sealed
   pages from parity, also during normal reads, without stopping readers.
6. Endpoints `GET /v2/proof/inclusion?seq=k&tree_size=n` and
   `GET /v2/proof/consistency?first=m&second=n`, O(log N) time and space.
7. Wired into the app: every event v1 ingests is also appended to one global MMR; the tree is
   rebuilt from PostgreSQL when the disk is empty (Render free plan).

## Non-goals (this module)

* Removing the v1 chain, the per-stream lock or `SELECT … FOR UPDATE`. PostgreSQL stays the source
  of truth; making the MMR authoritative is Module II (transactional outbox).
* Ed25519 / ratcheting keys, replay filters, multiple API nodes (Module II).
* Signed tree heads, gossip between auditors, threshold signatures (Module II / section 6).
* "Zero-knowledge redaction" (named in the spec's summary table only, never specified; deferred).
* A workbench UI page. Proofs are shown through an audit CLI and a demo command.
* The full deterministic-simulation harness of section 6. Module I gets its own seeded fault
  injection for the disk (torn writes, bit flips) only.

## Anti-goals

* Breaking v1: the existing ingest, verify, lab and UI must behave exactly as today.
* A proof the client cannot check independently: every proof must verify with a standalone
  function that needs nothing but the proof, the leaf bytes and the root.
* Claiming RFC 9162 byte compatibility (see "RFC 9162" below).

## Constraints

* Go 1.27, module layout as today (`replace` directives to sibling modules).
* Dev machine is Windows 11 without a C compiler (`go test -race` unavailable there); deploy is
  Linux (Docker, Render free plan: ephemeral disk, one instance).
* Postgres stays on the v1 schema plus additive changes only (the v1 migration rule).

## Approaches considered

### Scope (decided by the user)

| Option | Decision |
|---|---|
| A. Standalone engine + demo | Not chosen |
| **B. Engine wired into the app beside v1** | **Chosen** |
| C. Replace v1 chain and lock now | Not chosen: pulls Module II forward, high risk |

### BLAKE3

| Option | Trade-off | Decision |
|---|---|---|
| **Write BLAKE3 ourselves** (hash mode only) | ~300 lines; must match the official test vectors | **Chosen**: keeps "from scratch" literal, no new dependency |
| Third-party library | Allowed by the spec (only Merkle/DB libs are banned), faster (SIMD) | Fallback if our version is too slow for ingest |

### Bit-rot repair source

| Option | Trade-off | Decision |
|---|---|---|
| **XOR parity**: 1 parity page per stripe of 16 data pages | 6.25% extra disk; repairs one bad page per stripe | **Chosen** |
| Full mirror replica | Repairs anything; 100% extra disk and double writes | Not chosen |
| Rebuild from PostgreSQL | Always possible, but slow and not "block-level" | Last resort only (already needed for an empty disk) |

### Producer ring

| Option | Trade-off | Decision |
|---|---|---|
| **In-memory ring buffer** | Same lock-free protocol; no OS-specific mmap code | **Chosen** (deviation from the spec's "memory-mapped" wording, stated) |
| Memory-mapped ring | Matches spec wording; adds Windows/Linux mmap code and no durability gain, since the committer is the only disk writer | Not chosen |

## Design

### Where things live

* New Go module `04-data-systems/mmr` (sibling of `segstore`), packages:
  `mmr/blake3` (hash), `mmr` (tree math, proofs, verifier, engine), `mmr/pagestore` (pages,
  segments, parity, recovery, direct I/O, fault-injectable disk).
* `03-backend/logsentinel`: ingest hook, PostgreSQL leaf map, startup catch-up, `/v2` handlers,
  `cmd/mmr-audit` (auditor client) and `cmd/mmr-demo` (screenshot proof).

### Hashing

* `p` = leaf index (0-based, the "seq" of the proof API), 8 bytes big-endian.
* `height` = 1 byte. A node covering s leaves has height ⌈log2 s⌉ (leaf 0, perfect subtree of
  2^h leaves h). This one rule gives every node a height, including the nodes that join peaks.
* `canonical_event_bytes`: the v1 event fields, each length-prefixed (u32 big-endian), in order
  stream_id, seq_no (8 bytes), event_id, occurred_at (canon format), actor, action, severity,
  canonical payload JSON. Length prefixes make the encoding unambiguous without v1's `|` rule.
* Root of an empty log: BLAKE3 of the empty string.

### RFC 9162

RFC 9162 defines the tree *shape* and the proof algorithms (largest power of two on the left).
An MMR's peaks, joined right to left, produce exactly that shape: the left part is always the
largest perfect subtree (the first peak). So the engine stores MMR nodes and computes RFC-shaped
roots and proofs, but with the spec's BLAKE3 formulas (with p and height) instead of RFC 9162's
SHA-256 ones. Result: RFC 9162-shaped, not byte-compatible. Documented as such.

### Tree math and proofs

* Stored nodes: the MMR node array in post-order (the standard MMR position numbering). Nodes
  never change once written.
* A subtree hash for any leaf range of the RFC shape is either one stored node (perfect, aligned
  range) or the join of stored peaks (the right "spine"), computed on demand and memoised per
  request. Proof generation is O(log N) hash reads/computations.
* Historical sizes (`tree_size=n` below the current size) work because nodes are immutable: the
  proof for size n uses only nodes that existed at size n.
* Verifier functions `VerifyInclusion(leafIndex, size, leafHash, proof, root)` and
  `VerifyConsistency(m, n, rootM, rootN, proof)` depend only on `mmr/blake3`.

### Page storage

* Files: `nodes/NNNNNN.seg` (32-byte node hashes), `leaves/NNNNNN.seg` (fixed-size leaf
  back-references: stream_id ≤ 64 bytes + seq_no), each 64 MiB = 16,384 pages; plus a `.par`
  parity file per segment.
* Page = 4096 bytes: header {magic, format version, generation epoch u32, start index u64, record
  count u16, CRC32C u32} + fixed-size records.
* **Pages are write-once** (revision while planning milestone 2): a commit writes only fresh pages
  and never rewrites a page holding committed records, so a torn write can only hit uncommitted
  pages. Pages may be partly filled; the start index in each header locates records, through an
  in-memory page index rebuilt at open (one entry per page). Cost: some unused space per commit
  under light load; group commit fills pages under load.
* Superblock: two alternating 4 KiB slots, each {epoch, committed node count, committed leaf count,
  root, CRC}. The committer writes data pages, syncs, then writes the next superblock slot and
  syncs. The newest valid slot is the commit point.
* The **first** superblock of a store is written to a temporary file, synced and renamed into
  place (revision in milestone 3, after a crash test hit a power cut during the very first
  commit): "no superblock file" then means a new store, and an existing file always holds a
  valid slot, so both slots invalid is real corruption.
* Epoch: incremented on every open, written into every page written in that run. A page beyond the
  commit point with an older epoch is leftover from a crash, never data.
* Direct I/O: Linux `O_DIRECT` with 4096-aligned buffers; Windows
  `FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH`; other systems buffered I/O + fsync. Build tags.
* Every file access goes through a small `Disk` interface (ReadAt, WriteAt, Sync, Truncate) so
  tests can inject torn 512-byte sector writes and bit flips with a seeded PRNG.

### Recovery

* Open: read the superblock; every page at or past the commit point that fails its CRC or carries
  a stale epoch is a **torn tail**: truncate to the committed node count (which always ends on a
  complete leaf, i.e. on a peak boundary), recompute the active stripe's parity.
* A page before the commit point that fails its CRC is **bit rot**: rebuild it as XOR of the
  stripe's parity page and its other 15 pages, check the CRC, write it back. This runs on open
  (a full scrub) and on any read that hits a bad page; readers of other pages are never blocked
  (repair locks one stripe).
* Two bad pages in one stripe cannot be repaired from parity: the engine reports it and the app
  falls back to rebuilding from PostgreSQL.

### Lock-free append path

* `Append(leaves [][]byte) (first uint64, err error)`: a producer reserves `[first, first+n)` with
  one atomic add on a ticket counter, hashes its leaves in its own goroutine, writes them into the
  ring slots for those indices, and marks each slot ready (per-slot atomic sequence number).
  A full ring makes producers wait for space (backpressure), not lose data.
* One committer goroutine takes ready slots strictly in index order, builds the new MMR nodes,
  writes pages (group commit: everything ready is written with one sync), advances the
  superblock, then publishes an immutable snapshot {size, peaks, root} through an
  `atomic.Pointer` and wakes the producers whose ranges are now durable.
* Readers (proofs, head) take the current snapshot and never lock. No global mutex on any path.

### Wiring into the app

* The hook lives in the store layer (`store.Ingest`), right after `COMMIT`, so every path is
  covered, including the workbench's own `ls-workbench` audit events. The batch's committed
  events are appended with one `Append`. The MMR therefore never contains an event PostgreSQL
  rolled back. An idempotent replay returns before the hook and appends nothing.
* If the MMR append fails after PostgreSQL committed (disk full, I/O error), the ingest still
  succeeds (PostgreSQL is the source of truth in Module I): the error is logged, counted in
  `/v1/stats`, and the next catch-up fills the gap.
* New table `mmr_leaves(leaf_index PK, stream_id, seq_no, leaf_hash, created_at)` with a
  **non-unique** index on (stream_id, seq_no). It maps proofs back to events. It is not unique
  because the Forensics Lab reset deletes demo streams and re-seeding reuses the same
  (stream_id, seq_no); the MMR keeps both the old and the new leaf, as an append-only log must.
  Rows are written after each MMR commit (idempotent insert on leaf_index).
* Leaf hashes are stored, not only recomputable: the Lab's tamper modes edit events in
  PostgreSQL, so a rebuild must not re-hash events.
* Startup catch-up, in order:
  1. Empty or unusable MMR directory: rebuild by appending the stored `leaf_hash` values of
     `mmr_leaves` in leaf order (same log, same roots).
  2. Replay the MMR's own leaf back-references into `mmr_leaves` (fixes a crash between the MMR
     commit and the table write).
  3. Append PostgreSQL events that have **no** `mmr_leaves` row for their (stream_id, seq_no),
     ordered by (ingested_at, stream_id, seq_no). Known limit: a Lab reset + re-seed + crash
     inside the same few milliseconds can leave the re-seeded event without a leaf (lab-only).
* `GET /v2/leaf` returns the newest leaf for (stream_id, seq_no) and `matches`: whether the
  event currently in PostgreSQL still hashes to that leaf. After a Lab tamper this turns
  `false`, which is the MMR's view of the tampering.
* `tree_size` and `second` default to the current size when omitted.
* Endpoints (scope `audit`, like v1 verify):
  * `GET /v2/tree/head` → {size, root}
  * `GET /v2/proof/inclusion?seq=k&tree_size=n` → {leaf_index, tree_size, leaf_hash, path[], root}
  * `GET /v2/proof/consistency?first=m&second=n` → {first, second, path[], first_root, second_root}
    * `GET /v2/leaf?stream_id=&seq_no=` → {leaf_index, canonical bytes (base64), leaf_hash,
    matches}, so a client can find and check an event's leaf.
* The MMR directory is `$LS_DATA_DIR/mmr`.
* `cmd/mmr-audit`: fetches a head, proofs and the leaf, verifies locally with the standalone
  verifier, and checks consistency against a previously saved head (catches equivocation).
* `cmd/mmr-demo`: walkthrough (appends, proofs, a tampered proof rejected), crash and bit-rot
  recovery on a fault-injected disk, throughput of the append path.

## Verification

* BLAKE3: the official test vectors (input lengths 0 … 102,400, hash mode).
* Proofs: for random sizes up to a few thousand, every inclusion proof and every (m, n)
  consistency pair checked against a brute-force tree built directly from the RFC 9162 definition;
  any flipped byte in a proof, leaf or root must fail verification.
* Storage: seeded fault injection across 1,000 seeds: torn sector writes at random points of a
  commit, then reopen → no committed leaf lost, the uncommitted tail gone, roots unchanged; random
  bit flips in sealed pages → repaired, reads during repair still correct, repair under 50 ms.
* Concurrency: many producers appending at once → leaf indices contiguous with no gaps or
  duplicates, every producer's leaves land at its reserved indices, and the root equals a
  single-threaded rebuild. Run with `-race` inside a Linux Docker container (the Windows host has no
  C compiler).
* App: integration test (existing `LS_TEST_DATABASE_URL` pattern): ingest → proofs verify;
  empty data dir → rebuild gives the same root; v1 test suite unchanged and green.

## Left to the builder

Exact page header layout and magic, the ring size, the committer's batching limits, error type
names, Go API naming within the packages above, and the demo's presentation.

## Milestones (each ends tested and demoable)

1. BLAKE3 + MMR math + proofs + verifier (in-memory node store).
2. Page storage, superblock, parity, recovery, direct I/O, fault-injection tests.
3. Lock-free append path (ticket, ring, committer, snapshots) + race tests in Docker.
4. App wiring: ingest hook, `mmr_leaves`, catch-up/rebuild, `/v2` endpoints, audit CLI, demo,
   README.
