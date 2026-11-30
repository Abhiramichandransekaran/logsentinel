# Module II: Byzantine-resilient distributed ingestion and dual-store reconciliation

Spec: "LogSentinel v2: Adversarial Distributed Log Vault", section 3 (Module II), plus the
"Authentication & Keys" and "Dual-Write Atomicity" rows of section 1. Approved by the user
on 2026-11-30 ("based on requirement you can do"), after the approach summary in chat.

## Why

v1 trusts static HMAC secrets (a stolen secret forges any past or future request), keeps
replay nonces in one process's memory (useless across replicas), and dual-writes PostgreSQL
and disk segments (a crash between the two commits splits the stores). Module II removes all
three and makes the ingest tier horizontally scalable.

## Goals (each maps to a spec line)

1. **Forward-secure agent keys.** Ed25519, a new key every 60 s or 100,000 events,
   `K(i+1) = HKDF-SHA256(K(i), epoch_salt)`, old key zeroized. A stolen live key cannot sign
   for a closed epoch.
2. **Distributed replay gate.** Partitioned, time-bucketed Cuckoo filter in Valkey, updated
   by atomic Lua scripts, 120 s validity window. `|T_server - T_client| <= 30 s` (HLC-adjusted)
   is checked *before* the signature, so a flood of junk costs no Ed25519 work.
3. **MMR log is authoritative; PostgreSQL is a projection.** Ingest is acknowledged once the
   event is durable in the MMR event log. A consumer fills PostgreSQL asynchronously and
   idempotently, tracking a committed-leaf watermark.
4. **Checkpoint anchors.** Every 1,000 leaves: MMR root + cumulative XOR of the materialized
   `entry_hash` values in PostgreSQL + signatures from 2f+1 verifier nodes.
5. **Divergence isolation.** A mismatch between MMR and PostgreSQL is narrowed to the exact
   leaf range in O(log N) round trips by bisection, never a full scan.
6. **At least three stateless API nodes**, exactly-once ingest across them.

## Non-goals

- Multi-instance deployment on Render (free plan = one instance). The full topology runs in
  local Docker; Render runs all roles in one process.
- Replicating the log node itself (consensus on the log). The log node is the single writer
  Module I built; Byzantine tolerance comes from the verifier quorum signing what it checked.
- Removing v1 endpoints. v1 HMAC ingest keeps working (precedent: Module I option B) but goes
  through the same new write path from milestone 3.

## Anti-goals

- Any path where an acknowledged event is not in the MMR log.
- A replay gate that fails open when Valkey is down (it returns 503 instead).

## Architecture

```
agents (Ed25519 ratchet) --> LB --> api-1 / api-2 / api-3   (stateless: clock check, replay
                                         |                    gate in Valkey, signature, schema)
                                         v
                                     log node  (single writer: dedupe, per-stream seq, event
                                         |      WAL + MMR, group commit, then ack)
                          projector -----+-----> PostgreSQL (events, v1 chain, segments,
                                         |                   watermark, cumulative XOR)
                     verifier x4 <-------+  (recompute root + XOR, sign; 3 of 4 = anchor)
```

Roles are flags of the same binary (`LS_ROLE=all|api|log|verifier`). `all` is the default and
what Render runs.

## Milestones

### M1. Forward-secure Ed25519 agent auth (this milestone first)

- `sigauth` gains the key schedule: `seed(i+1) = HKDF-SHA256(ikm = seed(i), salt =
  "logsentinel/v2/epoch-salt" || agent_id || u64be(i+1), info = "ed25519-seed", 32 bytes)`,
  signing key `ed25519.NewKeyFromSeed(seed(i))`. Rotation when the epoch is 60 s old (from its
  first use) or has signed 100,000 events. The old seed and private key bytes are overwritten
  with zeros.
- **Key announcements.** The server never holds an agent secret, so it cannot derive the next
  public key. Before wiping key i, the agent signs `announce(agent, i+1, pub(i+1),
  opened_at)` with key i. Requests carry unacknowledged announcements in a header; the server
  verifies the chain from the last epoch it knows and stores it (PostgreSQL `agent_epochs`,
  shared by all API nodes). Enrollment = epoch 0's public key in the keyring JSON (no secret).
- **Epoch rules on the server.** A request under epoch e is accepted only if e is the agent's
  latest epoch, or e = latest-1 within a 5 s grace after it closed (in-flight requests), and the
  epoch is at most 60 s + 10 s grace old and has carried at most 100,000 events. Older epochs:
  `closed_epoch`. A stolen key(j) can derive later keys but never key(i < j) (HKDF is one-way),
  so it cannot forge closed epochs.
- **Order of checks:** headers present -> clock window (|T_server - T_client| <= 30 s on the HLC
  physical clock) -> replay gate -> Ed25519 signature -> epoch rules -> scope. Ruling: v1 checks
  the signature first so unauthenticated callers learn nothing about skew; the spec requires
  the opposite for DoS resistance, and the spec wins. The only thing leaked is "your clock is
  off", which an attacker already knows.
- **HLC.** New package `hlc` (physical ms + logical counter, max-drift bound). The API node
  stamps every accepted request; M3 orders by it.
- `POST /v2/logs/ingest`: same body and Idempotency-Key as v1, Ed25519 headers. Until M3 it
  writes through the existing v1 store path.
- `cmd/agent -v2`: the ratcheting agent, state (current seed, epoch, pending announcements)
  kept in a file that is overwritten on each rotation.
- Replay gate behind an interface; M1 ships the in-process implementation.

### M2. Valkey replay gate

- Valkey container in Docker; Render: Render Key Value (to confirm on the free plan; if not
  available, Render falls back to the in-process gate, which is correct for one instance).
- Key `rg:{partition}:{bucket}`: 16 partitions by nonce hash, 10 s buckets, 13 live buckets
  (120 s + clock allowance), each a Cuckoo filter (4 slots per bucket, 32-bit fingerprints,
  partial-key alternate index) stored as a Valkey string, expiring after 150 s.
- "Bloom-backed": a cuckoo insert that fails after the kick limit falls into a per-bucket Bloom
  filter, so the gate never has to forget or refuse a nonce because a filter is full.
- One Lua script = check every live bucket of the partition, then insert. Atomic in Valkey, so
  two API nodes racing the same nonce: exactly one wins.

### M3. MMR-first write path, projector, three API nodes

- Log node: per-(stream, event_id) dedupe and Idempotency-Key store, per-stream seq_no, event
  WAL (segstore frames, fsync) then MMR append (group commit), then ack. Recovery: WAL entries
  past the MMR size are re-appended.
- Projector: reads the WAL from the PostgreSQL watermark, writes events with v1 chain hashes,
  segment frames, `mmr_leaves` and the cumulative XOR, and advances the watermark in the same
  transaction (exactly-once).
- Docker: Valkey, log node, api-1..3 behind nginx, PostgreSQL.

### M4. Checkpoint anchors, verifier quorum, bisection

- Every 1,000 leaves the log node proposes {size, root, pg_xor}. Four verifiers each keep their
  own copy of the tree from the WAL, read the PostgreSQL XOR themselves and sign only what they
  recomputed. 3 of 4 signatures (2f+1, f = 1) make the anchor. Ruling: a set of 2f+1 individual
  Ed25519 signatures (a quorum certificate), not a cryptographic threshold scheme; it gives the
  same guarantee to a verifier of the anchor and needs no distributed key generation.
- Bisection: prefix-XOR on both sides, so any range digest is O(1); halving finds the first
  divergent leaf in about log2(N) round trips.

## Left to the builder

Header names, error codes, file layout, exact grace values beyond those above.
