# Module I, Milestone 4: Wiring the MMR into LogSentinel — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Every event the app ingests is also appended to one global MMR on disk; `/v2` endpoints serve heads, inclusion and consistency proofs and leaf lookups; the tree is rebuilt from PostgreSQL when the disk is empty; an auditor CLI verifies proofs independently.

**Architecture:** `store.Store` owns a `mmr.DiskTree` + `mmr.Appender` in `$LS_DATA_DIR/mmr`. `store.Ingest` appends the committed batch after `COMMIT` and records rows in a new table `mmr_leaves`. `store.Open` runs the startup reconciliation (rebuild / replay / catch-up) before starting the appender. Handlers in `internal/api/v2.go`. CLI `cmd/mmr-audit`.

**Spec:** `docs/superpowers/specs/2026-11-30-module-i-mmr-storage-design.md`, section "Wiring into the app".

## Global Constraints

- Canonical event bytes: each field length-prefixed with a u32 big-endian length, in order: stream_id, seq_no (the 8-byte big-endian value, also length-prefixed), event_id, occurred_at (v1 `canon.Time` string), actor, action, severity, canonical payload JSON.
- Leaf reference (≤ 79 bytes): `[len(stream_id) u8][stream_id][seq_no u64 BE]` (stream ids are ≤ 64 bytes by the ingest validator).
- `mmr_leaves(leaf_index BIGINT PRIMARY KEY, stream_id TEXT NOT NULL, seq_no BIGINT NOT NULL, leaf_hash TEXT NOT NULL /* hex */, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`, non-unique index `(stream_id, seq_no, leaf_index DESC)`. Additive migration only.
- MMR failure after the PostgreSQL commit never fails the ingest: logged, counted (`/v1/stats` → `mmr.append_failures`), fixed by the next startup catch-up.
- Startup order: open the tree (on any open error, rename the dir to `mmr.broken-<unix>` and start empty) → verify overlap with `mmr_leaves` (mismatch → move aside, start empty) → rebuild/extend from stored `leaf_hash` rows of the contiguous prefix (rows after a gap are deleted) → replay tree leaves past the table into `mmr_leaves` → append events with no `mmr_leaves` row for their (stream_id, seq_no), ordered by (ingested_at, stream_id, seq_no) → start the appender.
- One app instance per database (the tree is on that instance's disk): documented.
- `/v2/*` need scope `audit`. Hashes hex. `tree_size` / `second` default to the current size. Errors: 400 `bad_request`, 404 `not_found`, 503 `mmr_unavailable`.
- Integration tests use `LS_TEST_DATABASE_URL=postgres://logsentinel:logsentinel@localhost:5434/logsentinel_test?sslmode=disable` (separate DB, never the app's).
- No commits (standing instruction).

## Review Focus

1. Restart with an empty data dir (Render) gives the same root and proofs. Task 2 `TestMMRRebuildFromDatabase`.
2. Lab tamper on a PostgreSQL row → `/v2/leaf` says `matches: false`, proofs of the leaf still verify. Task 3 `TestV2LeafDetectsTamper`.
3. Concurrent ingests to different streams → contiguous leaves, every event has exactly one row. Task 2 `TestMMRConcurrentIngest`.
4. MMR append failure → ingest 200, counter up, next start catches the event up. Task 2 `TestMMRAppendFailureCaughtUp`.
5. Bad parameters (seq ≥ size, first = 0, first > second, non-numeric) → 400, never 500. Task 3 `TestV2BadParams`.

---

### Task 1: Module wiring and encodings
**Files:** Modify `03-backend/logsentinel/go.mod`, `Dockerfile`; Create `internal/store/mmr.go` (encodings only in this task), Test `internal/store/mmr_test.go`
**Produces:** `func CanonicalEvent(l *chain.Link) []byte`; `func encodeLeafRef(stream string, seq int64) []byte`; `func decodeLeafRef(b []byte) (string, int64, error)`.
- [ ] Failing tests: `TestCanonicalEventUnambiguous` (moving a character between adjacent fields, e.g. actor "ab"/action "c" vs "a"/"bc", changes the bytes; equal links give equal bytes; seq 1 vs 256 differ); `TestLeafRefRoundTrip` (64-char stream, seq 0 and MaxInt64; length ≤ 79; truncated input → error).
- [ ] Implement; `go.mod`: `replace mmr => ../../04-data-systems/mmr` + `require mmr v0.0.0-00010101000000-000000000000`; Dockerfile copies `04-data-systems/mmr`.
- [ ] `go test ./internal/store/ -run 'Canonical|LeafRef'` → PASS; `go build ./...` → ok.

### Task 2: Store lifecycle — open, reconcile, ingest hook, stats
**Files:** Modify `internal/store/mmr.go`, `store.go` (Open/Close), `ingest.go` (hook), `migrations/003_mmr.sql` (new, embedded); Test `internal/api/mmr_integration_test.go`
**Produces:** `func (s *Store) MMR() *mmr.DiskTree` (nil if disabled); `type MMRStatus struct { Size uint64; Root string; AppendFailures int64; Startup MMRStartup }`, `type MMRStartup struct { MovedAside string; Rebuilt, Replayed, CaughtUp uint64; Gap bool }`; `func (s *Store) MMRStatus() MMRStatus`; `func (s *Store) LeafFor(ctx, stream string, seq int64) (index uint64, ok bool, err error)`; `func (s *Store) EventLink(ctx, stream string, seq int64) (*chain.Link, error)`.
- [ ] Failing integration tests (`newEnv` pattern, streams `demo-it-mmr-*`): `TestMMRIngestAppendsLeaves` (ingest 3 batches → for every event a `mmr_leaves` row whose `leaf_hash` equals `mmr.LeafHash(index, CanonicalEvent(link))` and equals the tree's leaf node); `TestMMRConcurrentIngest` (8 goroutines × 5 batches on 8 streams → rows tile `[0, size)` with no gaps, one row per event); `TestMMRRebuildFromDatabase` (close, reopen the store with a NEW empty data dir → same size and root, `Startup.Rebuilt == size`); `TestMMRAppendFailureCaughtUp` (close the store's appender to simulate a failure, ingest → HTTP 200 and `AppendFailures == 1`; reopen same dir → `CaughtUp ≥ 1` and the event has a row and a matching leaf).
- [ ] Implement per Global Constraints; `/v1/stats` gets an `mmr` object from `MMRStatus()`.
- [ ] Run integration tests → PASS; whole existing suite still PASS.

### Task 3: `/v2` endpoints
**Files:** Create `internal/api/v2.go`; Modify `server.go` (routes); Test `internal/api/mmr_integration_test.go`
**Produces:** `GET /v2/tree/head` → `{size, root}`; `GET /v2/proof/inclusion?seq=&tree_size=` → `{leaf_index, tree_size, leaf_hash, path[], root}`; `GET /v2/proof/consistency?first=&second=` → `{first, second, path[], first_root, second_root}`; `GET /v2/leaf?stream_id=&seq_no=` → `{leaf_index, leaf_hash, canonical (base64), event_present, matches}`.
- [ ] Failing tests: `TestV2ProofsVerifyClientSide` (ingest; for each event: `/v2/leaf` → `matches`, `LeafHash(index, canonical) == leaf_hash`, inclusion verifies against the head root; save head, ingest more, consistency(old, new) verifies); `TestV2LeafDetectsTamper` (lab tamper `actor` on one event → `matches: false`, inclusion of its leaf still verifies); `TestV2BadParams`; `TestV2NeedsAuditScope` (no credentials → 401).
- [ ] Implement; run → PASS.

### Task 4: Auditor CLI, live run, docs
**Files:** Create `cmd/mmr-audit/main.go`; Modify `README.md`
- [ ] `mmr-audit -url -key -stream -seq -state`: GET head; if a saved head exists, verify consistency from it (shrink or failure → `SPLIT VIEW / REWRITE DETECTED`, exit 1); if stream/seq given, fetch leaf + inclusion, recompute `LeafHash` locally and verify (prints `VALID` / `TAMPERED`); save the head.
- [ ] Rebuild the Docker app (`docker compose … up -d --build`), run the CLI against it: first run saves the head; ingest via Forensics Lab scenario; second run → consistency VALID; lab tamper → `TAMPERED`. Reset the tampered demo stream afterwards.
- [ ] README: Module I milestone 4 section (endpoints, startup reconciliation, single-instance note, how to run the CLI), measured facts only.
- [ ] Full verification: `go vet ./... && go test ./...` (unit) + integration with `LS_TEST_DATABASE_URL`, mmr module tests.
