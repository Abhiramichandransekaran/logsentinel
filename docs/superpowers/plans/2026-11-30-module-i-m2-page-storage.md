# Module I, Milestone 2: Page Storage, Recovery, Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Persist the MMR on disk in write-once 4 KiB pages with CRC32C, survive crashes (torn tail discarded, nothing committed lost) and repair bit rot from XOR parity, including on the read path, with seeded fault injection across 1,000 seeds.

**Architecture:** New package `mmr/pagestore` (generic): a file-system abstraction (real files with direct I/O, and an in-memory FS that can crash with torn 512-byte sectors and flip bits), the page codec, an A/B superblock, and a record log (segments of fixed capacity, write-once pages, an in-memory page index, XOR parity per 16-page stripe, scrub and repair). Package `mmr` gets `DiskTree`, an MMR over two record logs (32-byte nodes, 80-byte leaf references) that commits through the superblock and implements `NodeReader`.

**Tech Stack:** Go 1.27.4, standard library + `syscall` (build-tagged direct I/O). No third-party modules.

**Spec:** `docs/superpowers/specs/2026-11-30-module-i-mmr-storage-design.md` (sections "Page storage", "Recovery", "Verification"). Milestone 1 code: `04-data-systems/mmr`.

## Global Constraints

- Page = 4096 bytes. Header = 32 bytes: `[0:4]` magic `"LSMP"`, `[4]` version 1, `[5]` kind (1 node, 2 leaf-ref), `[6:8]` record count u16, `[8:12]` epoch u32, `[12:20]` start record index u64, `[20:28]` zero, `[28:32]` CRC32C (Castagnoli) over `[0:28] ‖ [32:4096]`. All integers big-endian.
- Payload capacity 4064 bytes: 127 node records (32 B) or 50 leaf-ref records (80 B) per page.
- **Pages are write-once**: a commit writes only fresh pages after the last committed page and never rewrites a page that holds committed records (a torn write can then only hit uncommitted pages). The start index in each header locates records; partly filled pages are allowed.
- Segment capacity: `SegmentPages` pages (default 16,384 = 64 MiB); files grow as pages are written (no preallocation). Names: `nodes-NNNNNN.seg`, `nodes-NNNNNN.par`, `refs-NNNNNN.seg`, `refs-NNNNNN.par`, `superblock` (flat directory).
- Parity: stripe = 16 consecutive pages of a segment; parity page k of `.par` = XOR of the stripe's 16 pages (missing pages count as zero). Parity pages have no header; a repair is accepted only if the rebuilt page passes its own CRC.
- Superblock: file `superblock`, two 4096-byte slots at offsets 0 and 4096, slot = commit number mod 2. Slot: `[0:4]` `"LSSB"`, `[4]` version 1, commit u64, epoch u32, leaves u64, node pages u64, node records u64, ref pages u64, ref records u64, root [32]byte, CRC32C over the slot with the CRC field zeroed (CRC in the last 4 bytes). The valid slot with the highest commit number wins.
- Epoch: on every open, epoch = superblock epoch + 1; written into every page and superblock of that run. A committed page whose epoch is greater than its superblock's epoch is corrupt.
- Commit order: write data pages → write parity pages → sync segment and parity files → write superblock slot → sync superblock. A commit is acknowledged only after the superblock sync.
- Direct I/O: Linux `O_DIRECT`, Windows `FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH`, other OS buffered + fsync; fall back to buffered (reported) if the OS refuses. All I/O is page-sized at page-aligned offsets from 4096-aligned buffers.
- Repair of one page must finish in under 50 ms (spec section 6).
- No commits (standing user instruction). Run `go` commands from `04-data-systems/mmr`. `-race` and Linux `O_DIRECT` run in Docker: `docker run --rm -v "D:/logsentinel/04-data-systems/mmr:/src" -w /src golang:1.27 go test -race ./...`.

## Review Focus

1. Two corrupt pages in one stripe: unrepairable, reported as `ErrUnrepairable`, other stripes still readable. Test in Task 4: `TestLogDoubleFaultInStripe`.
2. A crash that tears the superblock write itself: the previous slot wins and the new pages are discarded. Test in Task 3: `TestSuperblockTornNewestSlot` and Task 6 seeds.
3. A log that crosses segment boundaries (stripes and parity per segment). Tests in Task 4 use `SegmentPages: 32`.
4. A page rewritten with a *valid* CRC but different content (forgery, not rot): CRC passes, the MMR root check at open must catch it. Test in Task 5: `TestDiskTreeRootMismatchOnForgery`.
5. Readers during repair: concurrent reads of other stripes return correct data, with `-race` clean. Test in Task 4: `TestLogConcurrentReadsDuringRepair` (run under `-race` in Docker in Task 6).

---

### Task 1: Page codec

**Files:** Create `04-data-systems/mmr/pagestore/page.go`, Test `04-data-systems/mmr/pagestore/page_test.go`

**Interfaces:**
- Produces: `const PageSize = 4096`, `const HeaderSize = 32`, `const PayloadSize = PageSize - HeaderSize`; `const KindNode, KindRef uint8 = 1, 2`; `type PageHeader struct { Kind uint8; Count uint16; Epoch uint32; Start uint64 }`; `func EncodePage(dst []byte, h PageHeader, payload []byte)` (dst len PageSize, payload ≤ PayloadSize, rest zero); `func DecodePage(src []byte) (PageHeader, []byte, error)`; `var ErrPageCorrupt`; `func AlignedBuffer(n int) []byte` (len n, address multiple of 4096).

- [ ] **Step 1: Failing tests.** `TestPageRoundTrip` (random header + payload in, same out; unused payload bytes are zero); `TestPageEveryBitFlipDetected` (flip each of the 32,768 bits of an encoded page → `ErrPageCorrupt`); `TestPageRejectsBadMagicVersionKind`; `TestAlignedBuffer` (address % 4096 == 0 for sizes 4096, 8192, 65536).
- [ ] **Step 2: Run** `go test ./pagestore/ -run Page -v` → FAIL (undefined).
- [ ] **Step 3: Implement** per Global Constraints (CRC table `crc32.MakeTable(crc32.Castagnoli)`; Go uses the CPU's CRC32C instructions when present).
- [ ] **Step 4: Run** → PASS.

### Task 2: File systems (real with direct I/O; in-memory with crashes)

**Files:** Create `pagestore/fs.go` (interfaces + `OSFS`), `pagestore/direct_linux.go`, `pagestore/direct_windows.go`, `pagestore/direct_other.go`, `pagestore/memfs.go`; Test `pagestore/fs_test.go`

**Interfaces:**
- Produces:
  - `type File interface { ReadAt(p []byte, off int64) (int, error); WriteAt(p []byte, off int64) (int, error); Sync() error; Truncate(size int64) error; Size() (int64, error); Close() error }`
  - `type FS interface { Open(name string) (File, error) /* create if missing */; Remove(name string) error; Exists(name string) (bool, error) }`
  - `func NewOSFS(dir string) (*OSFS, error)`; `func (f *OSFS) DirectIO() bool` (true when the OS accepted direct I/O for the last opened file)
  - `func openDirect(path string) (*os.File, bool, error)` per OS (bool = direct I/O active)
  - `type MemFS`; `func NewMemFS() *MemFS`; `func (m *MemFS) CrashAfter(ops int)` (after that many WriteAt/Sync/Truncate calls every operation returns `ErrCrashed`); `func (m *MemFS) Crash(rng *rand.Rand)` (materialise a crash: every write since the file's last Sync is kept, dropped, or torn at 512-byte sector granularity, each sector independently old or new; then clears `CrashAfter`); `func (m *MemFS) FlipBit(name string, off int64, bit uint)` (changes durable content); `var ErrCrashed`

- [ ] **Step 1: Failing tests.** `TestMemFSSyncedWritesSurviveCrash`; `TestMemFSUnsyncedWritesTornBySector` (write 8 sectors unsynced, crash with 200 seeds: each sector is all-old or all-new, and across seeds all three outcomes (all kept, none kept, mixed) occur); `TestMemFSCrashAfter` (the N+1-th mutating call returns `ErrCrashed`); `TestMemFSFlipBit`; `TestOSFSRoundTrip` (temp dir: write two aligned pages, sync, close, reopen, read back; log whether direct I/O was active; on Windows and Linux expect `DirectIO() == true` unless the test temp FS refuses, in which case log the fallback).
- [ ] **Step 2: Run** `go test ./pagestore/ -run 'MemFS|OSFS' -v` → FAIL.
- [ ] **Step 3: Implement.** Linux: `os.OpenFile(path, O_RDWR|O_CREATE|syscall.O_DIRECT, 0o644)`, on `EINVAL` retry without it. Windows: `syscall.CreateFile` with `FILE_FLAG_NO_BUFFERING|FILE_FLAG_WRITE_THROUGH`, `OPEN_ALWAYS`, share read/write, wrapped by `os.NewFile`. Other: `os.OpenFile` without flags. `MemFS` keeps per file `durable []byte`, `cur []byte` and the list of unsynced writes.
- [ ] **Step 4: Run** → PASS.

### Task 3: Superblock

**Files:** Create `pagestore/superblock.go`, Test `pagestore/superblock_test.go`

**Interfaces:**
- Produces: `type Superblock struct { Commit uint64; Epoch uint32; Leaves, NodePages, NodeRecords, RefPages, RefRecords uint64; Root [32]byte }`; `func ReadSuperblock(fs FS) (Superblock, bool, error)` (bool false = no valid slot and no file: a new store); `func WriteSuperblock(fs FS, sb Superblock) error` (slot `sb.Commit % 2`, then Sync); `var ErrSuperblockCorrupt` (file exists, both slots invalid).

- [ ] **Step 1: Failing tests.** `TestSuperblockRoundTripAlternates` (commits 1..5 written; read returns the highest each time; slots alternate); `TestSuperblockTornNewestSlot` (write commit 7, crash during commit 8's slot write via `MemFS.CrashAfter` + `Crash`: read returns 7 or a fully valid 8, never an error); `TestSuperblockBothSlotsCorrupt` (flip a bit in both → `ErrSuperblockCorrupt`); `TestSuperblockNew` (empty FS → ok=false, nil error).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** per Global Constraints. **Step 4: Run** → PASS.

### Task 4: Record log with parity, scrub and repair

**Files:** Create `pagestore/log.go`, `pagestore/parity.go`, Test `pagestore/log_test.go`

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `type Options struct { SegmentPages int /* default 16384, multiple of 16 */ ; CachePages int /* default 1024 */ }`
  - `type Log`; `func OpenLog(fs FS, name string, kind uint8, recSize int, committedPages, committedRecords uint64, epoch uint32, opts Options) (*Log, LogReport, error)` — scans every committed page (CRC, kind, epoch ≤ epoch, start continuity), repairs bad committed pages from parity, verifies every stripe's parity and rewrites stale parity, discards pages beyond the commit point (zero-fills them within their segment, removes later segment files) and rebuilds the parity of stripes that contained them.
  - `type LogReport struct { Scanned, Repaired, ParityRewritten, TornDiscarded int; Unrepairable []uint64 /* page numbers */ }`
  - `func (l *Log) Append(records [][]byte) error` (fresh pages only; writes data then parity; no sync); `func (l *Log) Sync() error`; `func (l *Log) Pages() uint64`; `func (l *Log) Records() uint64`
  - `func (l *Log) Record(i uint64) ([]byte, error)` — page found by binary search over page start indices; a page failing its checks is repaired from parity under that stripe's mutex only, written back and synced; returns `ErrUnrepairable` if the rebuilt page fails its CRC
  - `func (l *Log) Repairs() int64` (read-path repairs so far); `var ErrUnrepairable`
  - `func (l *Log) Publish()` — makes everything appended so far visible to `Record` (called after the superblock commit); `Record` of an index ≥ published records returns `ErrRange` (`var ErrRange`). Published counts are read atomically.

- [ ] **Step 1: Failing tests** (all with `SegmentPages: 32`, `MemFS`):
  - `TestLogAppendReadAcrossSegments`: 20 random batches (1..400 records of 32 B) → every record reads back; pages span ≥ 3 segments; reopen with the same counts → identical.
  - `TestLogPagesAreWriteOnce`: record every `WriteAt` offset on `.seg` files across 50 appends: no committed page offset is written twice.
  - `TestLogReadRepairsBitRot`: flip a random bit in one committed page per stripe → `Record` returns correct data, `Repairs()` counts them, the page on disk is fixed (a second read does not repair again), each repair < 50 ms.
  - `TestLogOpenScrubRepairs`: same flips, then `OpenLog` → `LogReport.Repaired` equals the number of flipped pages; reads need no repair afterwards.
  - `TestLogDoubleFaultInStripe`: two flipped pages in one stripe → `ErrUnrepairable` for records there; records in other stripes still read; `OpenLog` lists both pages in `Unrepairable`.
  - `TestLogStaleParityRewritten`: flip a bit in a parity page → `OpenLog` reports `ParityRewritten ≥ 1`, and a later data-page repair in that stripe succeeds.
  - `TestLogDiscardsPagesBeyondCommit`: append and sync 3 batches, append a 4th without publishing, reopen with the 3-batch counts → `TornDiscarded > 0`, records of batch 4 unreadable (`ErrRange`), parity of the affected stripe matches its committed pages (a forced repair there succeeds).
  - `TestLogConcurrentReadsDuringRepair`: 8 goroutines read random records while bit flips are injected in random stripes → every read returns the right data.
- [ ] **Step 2: Run** `go test ./pagestore/ -run Log -v` → FAIL. **Step 3: Implement** (page cache: fixed-capacity map + clock eviction, guarded by one mutex; parity updates XOR the new page into the stripe's parity page, read-modify-write of the `.par` page). **Step 4: Run** → PASS.

### Task 5: DiskTree (MMR on disk)

**Files:** Create `04-data-systems/mmr/disktree.go`, Test `04-data-systems/mmr/disktree_test.go`

**Interfaces:**
- Consumes: `pagestore` (Tasks 1–4), `NodeHash`, `LeafPos`, `NodeCount`, `Root` (milestone 1).
- Produces:
  - `type DiskOptions struct { Pages pagestore.Options }`
  - `type DiskTree`; `func OpenDiskTree(fs pagestore.FS, opts DiskOptions) (*DiskTree, RecoveryReport, error)` — reads the superblock, opens both logs at its counts with the new epoch, checks `NodeRecords == NodeCount(Leaves)` and `RefRecords == Leaves`, recomputes `Root(t, Leaves)` and compares with the superblock root
  - `type RecoveryReport struct { Epoch uint32; Leaves uint64; Nodes, Refs pagestore.LogReport }`
  - `func (t *DiskTree) Append(leaves []Hash, refs [][]byte) error` — not safe for concurrent `Append` (milestone 3 adds the lock-free front end); safe alongside readers; `len(refs)` must equal `len(leaves)` (or refs nil = empty refs); each ref ≤ 79 bytes (`ErrRefTooLong`), stored as 1 length byte + data, padded to 80
  - `Node`, `Leaves` (`NodeReader`), `func (t *DiskTree) LeafRef(i uint64) ([]byte, error)`, `func (t *DiskTree) Root() Hash`, `func (t *DiskTree) Close() error`
  - `var ErrRootMismatch`
- Peaks are kept in memory so an append never reads old nodes.

- [ ] **Step 1: Failing tests:**
  - `TestDiskTreeMatchesMemTree`: random batches up to 3,000 leaves; after each `Append`, `Root` and random inclusion/consistency proofs from the disk tree equal those from a `MemTree` fed the same leaves; `LeafRef` round-trips.
  - `TestDiskTreeReopen`: close, reopen on the same FS → same leaves, root, proofs; epoch increased by 1.
  - `TestDiskTreeOSFS`: the same on a real temp dir through `NewOSFS` (direct I/O).
  - `TestDiskTreeRootMismatchOnForgery`: decode a committed node page, change one node hash, re-encode with a valid CRC, write it back, reopen → `ErrRootMismatch`.
  - `TestDiskTreeRefTooLong` → `ErrRefTooLong`, nothing appended.
- [ ] **Step 2: Run** `go test . -run DiskTree -v` → FAIL. **Step 3: Implement.** Append: build new nodes from in-memory peaks; `nodes.Append`, `refs.Append`, both `Sync`, `WriteSuperblock(commit+1, …, root)`, then publish counts to both logs and swap the in-memory peaks. **Step 4: Run** → PASS.

### Task 6: Seeded fault injection (1,000 seeds) and Linux/race run

**Files:** Test `04-data-systems/mmr/faults_test.go`

- [ ] **Step 1: Write `TestCrashRecoveryAcrossSeeds`** (skipped with `-short`): seeds 1..1000. Each seed: `MemFS`, `SegmentPages: 32`; append random batches (1..300 leaves) tracking acknowledged leaves; at a random operation count call `CrashAfter(k)`, keep appending until an error, then `Crash(rng)` and reopen. Assert: no error; `Leaves()` is the acknowledged count or acknowledged + the in-flight batch (when its superblock became durable); root and 20 random proofs equal a `MemTree` of that many leaves; continue appending 1 more batch after recovery and check again. Log counts of seeds where the in-flight batch survived vs. was discarded, and total torn pages discarded.
- [ ] **Step 2: Write `TestBitRotRepairAcrossSeeds`** (skipped with `-short`): seeds 1..1000. Build 2,000 leaves, flip 1 random bit in up to one random page per stripe (node and ref logs, data and parity files), then read every node through `Node` (read-path repair) or reopen (scrub), alternating by seed. Assert: correct root and nodes; every repair < 50 ms (log the maximum); no `ErrUnrepairable` (one fault per stripe).
- [ ] **Step 3: Run** `go test ./... -run 'AcrossSeeds' -v` → PASS (measurement tests over finished code; record counts and maximum repair time).
- [ ] **Step 4: Run in Linux Docker with the race detector:** `docker run --rm -v "D:/logsentinel/04-data-systems/mmr:/src" -w /src golang:1.27 go test -race -count=1 ./...` → PASS; and `go test -run OSFS -v ./pagestore/` there shows `O_DIRECT` active (or the logged fallback reason).

### Task 7: Demo and docs

**Files:** Modify `04-data-systems/mmr/cmd/mmr-demo/main.go`; Modify `README.md` (Module I section: milestone 2 done)

- [ ] **Step 1:** Add demo section "5. Disk: crash and bit-rot recovery" (before Scale): on a `MemFS`, append 3 committed batches, crash mid-way through a 4th (torn sectors), reopen → print the report (pages discarded, leaves kept = acknowledged, root equals the root before the crash: VALID); flip bits in 3 committed pages in different stripes → reads repair them, print repair times and REPAIRED; flip 2 pages in one stripe → UNREPAIRABLE reported (expected, labelled "double fault: rebuild from PostgreSQL in milestone 4"). Add "6. Real disk": 100,000 leaves through `NewOSFS` in a temp dir, report direct I/O on/off, append rate, reopen time, root equal after reopen.
- [ ] **Step 2: Run** `go vet ./... && go test ./... && go run ./cmd/mmr-demo` → tests PASS, demo `ALL CHECKS PASSED`, exit 0.
- [ ] **Step 3: Docs.** README: milestone 2 done; write-once pages and why; parity and its limit (one bad page per 16-page stripe); measured numbers only.
