# LogSentinel: Tamper-Evident Log Vault & Forensics Workbench

LogSentinel is a full-stack security platform. Services and simulated agents send **HMAC-signed** audit and authentication events. Each event is **deduplicated idempotently** and **hash-chained** so that any tampering is detectable. Events are stored twice: in **PostgreSQL** and in **immutable on-disk segment files with a sparse index**. The forensics engine then analyses them in real time to surface brute-force attacks, password sprays, session hijacks and privilege escalation, and to link each one to a likely root cause.

```
 agents ──HMAC──▶  POST /v1/logs/ingest ──▶ PostgreSQL (ledger, heads, idempotency)
 (cmd/agent)        │ sig · skew · nonce        └──▶ segment files (.seg + sparse .idx)
                    │ scope · validate ∥
                    ▼
 analyst ──bearer──▶ /v1/forensics/{verify, anomalies, timeline} ──▶ React workbench
```

**Live demo:** https://logsentinel-s7p8.onrender.com. Click a demo account on the sign-in page. It runs on a free plan, so the first visit after idle takes about 30 seconds to wake up.

| Workspace | What it contains |
|---|---|
| [`01-cybersecurity/sigauth`](01-cybersecurity/sigauth) | HMAC-SHA256 request signing, skew window, nonce replay cache, RBAC scopes; v2 forward-secure Ed25519 agent keys. [Threat model](01-cybersecurity/THREAT-MODEL.md) |
| [`02-frontend`](02-frontend) | React + TypeScript workbench: live stream, spike timeline, chain verifier, Forensics Lab |
| [`03-backend/logsentinel`](03-backend/logsentinel) | Go API (`pgxpool`), ingest pipeline, hash chain, forensics engine, simulated agent |
| [`04-data-systems/segstore`](04-data-systems/segstore) | Append-only segmented log: CRC32C frames, sparse offset index, sealing, torn-write recovery |
| [`04-data-systems/mmr`](04-data-systems/mmr) | v2 Module I (in progress): from-scratch BLAKE3, Merkle Mountain Range, inclusion and consistency proofs |

---

## Run it

### Option A: one command (Docker)
```bash
docker compose up --build
# open http://localhost:8080 and click a demo account
```

### Option B: local development
```bash
docker compose up -d db                       # Postgres 17 on :5433 (isolated)
cd 02-frontend && npm install && npm run build:demo && cd ..
cd 03-backend/logsentinel && go run ./cmd/server
# open http://localhost:8080
```
Frontend hot reload: `cd 02-frontend && npm run dev` → http://localhost:5173 (proxies `/v1` to :8080).

### Option C: use your own PostgreSQL (e.g. the `logsentinel` DB created in pgAdmin)
```powershell
$env:DATABASE_URL = "postgres://postgres:<YOUR_PASSWORD>@localhost:5432/logsentinel?sslmode=disable"
cd 03-backend/logsentinel; go run ./cmd/server
```
The schema migration is **additive only** (`CREATE … IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`). It works with the hand-created `events`, `streams` and `idempotency_keys` tables and never drops anything. If an existing table has a `NOT NULL` column the app doesn't know about, startup stops and names that column instead of failing on the first insert.

| Env var | Default | |
|---|---|---|
| `DATABASE_URL` | `postgres://logsentinel:logsentinel@localhost:5433/logsentinel` | |
| `LS_ADDR` | `:8080` | |
| `LS_DATA_DIR` | `./data` | segment files |
| `LS_KEYS_FILE` | `./config/keys.dev.json` | credentials and scopes |
| `LS_SKEW` | `5m` | signature timestamp window |
| `LS_LAB_ENABLED` | `true` | set `false` in production |
| `LS_WEB_DIR` | `../../02-frontend/dist` | built UI |
| `LS_KEYS_JSON` | (unset) | production keyring as JSON; overrides `LS_KEYS_FILE` |

---

## Deploy online (Render, one link)

The repository includes a [`render.yaml`](render.yaml) blueprint: one Docker web service plus a managed PostgreSQL.

1. On [render.com](https://render.com), choose **New → Blueprint** and select this repository. Render builds the `Dockerfile` and creates the database.
2. In the service's **Environment** tab, set **`LS_KEYS_JSON`** to your production keyring. It uses the same format as `config/keys.dev.json`, but with long random secrets. **Never use the dev keys in production**; they are public in this repository.
3. Open the service URL and sign in with a demo account. Set `LS_DEMO_USERS=false` once you create real users.

Notes:
* The app reads `$PORT` automatically and serves the UI and API from one origin, so session cookies stay first-party (`LS_COOKIE_SECURE=true` is set for HTTPS).
* Free tiers sleep when idle (the first request takes about 30 s) and have no persistent disk. That is fine: on every start, LogSentinel rebuilds its sealed backup files from PostgreSQL and verifies them.
* Any Docker host works the same way (Railway, Fly.io, a VM): provide `DATABASE_URL` and `LS_KEYS_JSON`.

## Sign-in and roles

People sign in with a **username and password** (bcrypt, cost 12). The server issues an **HttpOnly, SameSite=Strict session cookie** (8 h, revocable, stored server-side as a SHA-256 hash). Every state-changing request must also carry an `X-LS-CSRF` header. Five failed attempts from one IP lock that account for 10 minutes. **Every sign-in attempt and every account change is itself written to the hash-chained `ls-workbench` stream**, so the workbench audits itself. There is no public sign-up: an admin creates users under **Users & Access**.

| Demo account | Password | Role | Can do |
|---|---|---|---|
| `priya.analyst` | `Analyst#Demo2026` | analyst | live stream, incidents, timeline |
| `arjun.auditor` | `Auditor#Demo2026` | auditor | + hash-chain verification |
| `admin` | `Admin#Demo2026!` | admin | + Forensics Lab, user management |

Demo accounts are created and shown on the sign-in page only when `LS_DEMO_USERS=true`. **Set it to `false` in production** and set `LS_COOKIE_SECURE=true` behind HTTPS. Agents never use these logins; they keep using HMAC-signed API keys.

## 5-minute demo script

1. **Sign in as Security Admin, then Forensics Lab → Run attack simulation.** A signed agent ships ~180 events across `demo-auth`, `demo-iam`, `demo-data` and `demo-ops`.
2. **Overview.** The spike timeline shows the failed-login bursts (red bars above the threshold). Detected incidents:
   * **critical**: brute force on `admin` (36 failures from 3 IPs) *that then succeeds*
   * **critical**: `admin` grants itself `superadmin`, then exports `customers`, dumps `payments` and downloads `finance-reports`
   * **high**: password spray, 10 accounts from one IP
   * **medium**: bob's session token used from 4 countries in 5 minutes

   **Root-cause hints:** both critical incidents happened *during deploy `auth-service v2.4.0`* ("relaxed login rate-limit"), and the hijack falls within the lifetime of `tok-bob-7f3a`.
3. **Live Stream.** Incident evidence rows are highlighted. Click any row: your **browser recomputes the SHA-256** of that record and shows whether it matches, so you don't have to trust the server.
4. **Forensics Lab → Attack the API.** Run replay, forged signature, stale timestamp, body tampering, scope abuse, duplicate retry and a 200-request concurrent burst. Each one hits the real HTTP endpoint and shows the exact status code it was refused with.
5. **Forensics Lab → Tamper.** Rewrite an actor in Postgres, edit a JSONB payload, delete a row, or flip one character inside a sealed segment file. The verifier names the **exact sequence number** where the chain broke and marks everything after it as untrusted.
6. **Chain Integrity → Verify all.** Untouched streams stay green; the tampered one is red.
7. **Help & Guide**: a plain-language page for end users covering what the product does, what each alert means, and what to do next.

---

## API

| Method | Path | Scope | Purpose |
|---|---|---|---|
| POST | `/v1/logs/ingest` | `ingest` (HMAC only) | Append a batch (≤500 events). Requires `Idempotency-Key` |
| GET | `/v1/forensics/verify?stream_id=` | `audit` | Re-hash the chain in both stores; first broken seq |
| GET | `/v1/forensics/anomalies?minutes=&window=&bucket=&threshold=` | `read` | Spike series, incidents, correlations |
| GET | `/v1/forensics/timeline?minutes=&limit=` | `read` | k-way merged global timeline |
| GET | `/v1/events`, `/v1/streams`, `/v1/stats` | `read` | Browse, heads and segments, counters |
| POST | `/v1/lab/scenario`, `/v1/lab/tamper`, `/v1/lab/reset` | `lab` | Attack lab (only `demo-*` streams) |

**Signing** (see `01-cybersecurity/sigauth`):
```
StringToSign = "LS1-HMAC-SHA256\n" + METHOD + "\n" + requestURI + "\n" + unixTs + "\n" + nonce + "\n" + idempotencyKey + "\n" + hex(SHA256(body))
X-LS-Signature = hex(HMAC-SHA256(secret, StringToSign))       headers: X-LS-Key-Id, X-LS-Timestamp, X-LS-Nonce, Idempotency-Key
```
A complete client is in `03-backend/logsentinel/internal/client`. Load generator: `go run ./cmd/agent -mode load -n 5000 -workers 16`.

**Hash chain**
```
entry_hash = SHA256(prev_hash | stream_id | event_id | occurred_at_utc | actor | action | severity | canonical_payload_json)
```

---

## Proof it works

`go test ./...` in each module. Integration tests need `LS_TEST_DATABASE_URL` pointing at a **separate test database**, never the one a running app uses (tests rewrite demo streams, and the running app would then rightly report its backup copy as diverged):

```bash
docker exec full-stack-learning-db-1 psql -U logsentinel -c "CREATE DATABASE logsentinel_test"   # once
export LS_TEST_DATABASE_URL="postgres://logsentinel:logsentinel@localhost:5433/logsentinel_test?sslmode=disable"
```

| Suite | What it proves |
|---|---|
| `sigauth` | altered body, wrong secret, swapped idempotency key, changed path, stale and future timestamps, unknown key, replay vs. legitimate retry, scope separation, nonce cache expiry and capacity; **v2 Module II** Ed25519 key ratchet (see below) |
| `segstore` | segment rolling and sealing, sparse-index lookups across segments, reopen and recover, torn-write repair, rollback limited to the active segment, CRC catches bit rot but not forgery |
| `canon`, `chain` | order and whitespace invariance, duplicate-key rejection; tamper detection for altered, deleted, reordered and re-hashed records |
| `algo` | sliding-window, merge and interval routines, cross-checked against brute force on random inputs; **Module IV** window quantile engine (see below): counted B-tree at node sizes 4/5/64, 2,400 random out-of-order streams (600 of them with retractions) vs. brute force, a forced all-hash-collision run, and the 1,000,000-event timing test |
| `mmr` (v2 Module I) | BLAKE3 against all 35 official vectors and streaming splits; roots, inclusion proofs (every index and size up to 128) and consistency proofs (every pair up to 96) element-for-element against a literal RFC 9162 implementation; every single-bit tamper of a proof rejected; split-view detection; O(log N) node reads; 1,000,000-leaf run; pages (every bit flip caught by CRC32C), superblock torn writes, parity repair on read and at open, double faults reported, write-once pages, forged nodes caught; 1,000 seeded power cuts and 1,000 seeded bit-rot runs; `-race` clean on Linux |
| `forensics` | rule regressions (private-IP churn is not "IP hopping"; a token only explains incidents involving its owner) |
| `api` (integration) | ingest across 4 segments; every tamper mode caught at the exact seq; **25 concurrent requests with the same Idempotency-Key → exactly 1 write**; all 9 lab scenarios; detection of the full attack story; crash recovery (orphan frame rolled back, lost segment dir back-filled) |

Measured on a dev laptop (Windows 10, Postgres in Docker):
* ingest: **~1,950 events/s** from the agent (10,000 events, 8 workers, batches of 200, every batch fsynced)
* full chain verification of a **10,000-record** stream across **10 segment files**, re-hashing every record in *both* stores and cross-checking them: **~0.86 s** (Postgres walk 585 ms, segment walk 208 ms)
* anomaly analysis (all rules plus k-way merge) over ~4,200 events: **~6 ms**

## v2 Module I: Merkle Mountain Range (complete: milestones 1-4)

v1 proves integrity with a linear SHA-256 chain per stream: checking anything means re-hashing the whole chain, and nothing can be proven about one event on its own. Module I adds a **Merkle Mountain Range (MMR)**, an append-only Merkle tree, so the log can hand an auditor a short proof instead. Code: [`04-data-systems/mmr`](04-data-systems/mmr). Design: [`docs/superpowers/specs/2026-11-30-module-i-mmr-storage-design.md`](docs/superpowers/specs/2026-11-30-module-i-mmr-storage-design.md).

**Milestone 1 (done):** hashing, tree, proofs and verifiers, in memory.
**Milestone 2 (done):** the tree on disk, surviving power cuts and bit rot ([`mmr/pagestore`](04-data-systems/mmr/pagestore), [`disktree.go`](04-data-systems/mmr/disktree.go)).
**Milestone 3 (done):** many writers at once, with no lock on the path ([`appender.go`](04-data-systems/mmr/appender.go)).
**Milestone 4 (done):** wired into the running app: every ingested event becomes a leaf, `/v2` proof endpoints, an independent auditor CLI (see "Milestone 4" below).

**Milestone 2: storage that heals itself**
* **4 KiB pages, write-once.** Each page header carries a generation epoch, the index of its first record and a CRC32C over header and payload. A commit only ever writes *fresh* pages and never rewrites a page that holds committed data, so a write torn by a power cut can only damage pages nobody was told about. Segment files hold up to 64 MiB (16,384 pages).
* **Commit point.** A two-slot superblock (commit N goes to slot N mod 2) records what is committed, including the tree root. Data pages are synced before the superblock, so the superblock never points at missing data.
* **Crash recovery.** On open, pages past the commit point are thrown away (the torn tail), so the log ends on the last committed peak.
* **Bit-rot repair.** Every 16 pages share one XOR parity page. A page that fails its checks, whether found at open or during a normal read, is rebuilt from the parity and the other 15 pages and written back. Only that stripe waits; reads elsewhere continue. Two bad pages in the same stripe cannot be rebuilt: this is reported, and milestone 4 rebuilds from PostgreSQL.
* **Forgery check.** CRCs only catch accidents (anyone can recompute one). On open every inner node is re-hashed from its two children and the result is compared with the committed root, so a node rewritten with a valid CRC is caught. A forger who rewrites a whole path *and* the superblock needs the signed tree heads of Module II to be stopped.
* **Direct I/O** (page cache bypassed): `O_DIRECT` on Linux, `FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH` on Windows, normal I/O plus fsync elsewhere.

Fault injection (simulated disk that tears 512-byte sectors on power loss and flips bits), 1,000 seeds each:

| Test | Result |
|---|---|
| Power cut at a random point of a commit, then reopen | 0 acknowledged events lost in 1,000 crashes; the unacknowledged batch was always all-or-nothing (gone 988 times, kept 12 times when its superblock had reached disk); 2,589 torn pages thrown away |
| Random bit flips (at most one damaged page per stripe, data or parity) | 3,217 damaged pages; 1,461 repaired during reads, 1,483 at open, 123 parity pages rewritten; slowest repair 13 ms (budget 50 ms) |
| Race detector, Linux (Docker, `go test -race ./...`) | clean; `O_DIRECT` active on ext4 |

Real disk (dev laptop, Windows 11, direct I/O on): 100,000 events in 100 durable commits of 1,000 in 2.6 s (about 39,000 events/s); 14.9 MiB on disk; reopen with full scrub and inner-node re-hash in 0.72 s.

**Milestone 3: lock-free appends**
1. **Reserve:** a writer claims leaf positions `[first, first+n)` with one atomic add on a ticket counter. (The spec says compare-and-swap; an atomic add does the same job in one step that never retries.)
2. **Write:** it hashes its leaves itself (`LeafHash(position, event)`), in parallel with other writers, into a ring of slots. Each slot has an atomic sequence number that says "free for ticket t" or "ready".
3. **Commit:** one committer goroutine takes the run of ready slots that starts at the next position, frees them for the next lap, and writes them as **one durable group commit**.
4. **Publish:** the tree head (size and root) is swapped atomically. Readers never lock and never see a size from one commit with the root of another. Writers whose leaves are now durable are woken.

The read path lost its last two shared locks (page cache, open-file table): with 8 cores a page read went from 122 ns to 26 ns.

| Test | Result |
|---|---|
| 16 writers × 100 appends | every leaf at exactly its reserved position, root equals a single-threaded rebuild; 1,600 appends became about 200 durable commits |
| A batch bigger than the whole ring (ring of 8 slots) | completes |
| `Close` while writers are mid-append | everything acknowledged is in the tree, nothing hangs |
| Disk fails while 8 writers wait | every writer is released with the disk error; nobody is told "ok" for leaves that are not durable |
| 200 power cuts with 8 concurrent writers | all 23,411 acknowledged leaves recovered |
| Race detector (Linux, `-race`, ×3): appender (all but the 200-seed run), atomic head, concurrent reads during repair, torn first commit | clean (the 200- and 1,000-seed runs were not repeated under `-race`: too much memory for this machine's Docker VM) |

This found one storage bug from milestone 2: a power cut during the *very first* commit of a new store left no valid superblock slot, which looked like corruption. The first superblock is now written to a temporary file and renamed into place, so a missing superblock means "new store" and an existing one always has a valid slot.

Real disk (dev laptop, Windows 11, direct I/O on), appends of 10 events, each waiting until durable, 3 s per run:

| Writers | Events/s | Events per durable commit |
|---|---|---|
| 1 | 578 | 10.0 |
| 4 | 1,023 | 20.3 |
| 16 | 4,069 | 80.0 |

A durable commit costs about 17 ms on this disk (5 files synced: node and reference pages, their parity, the superblock). One writer is limited by that latency; group commit lets 16 writers share each commit, for about 7× the throughput.

* **BLAKE3, written from scratch** ([`mmr/blake3`](04-data-systems/mmr/blake3)), passes all 35 official BLAKE3 test vectors.
* **Domain-separated hashes:** `leaf = BLAKE3(0x00 ‖ index ‖ event bytes)`, `node = BLAKE3(0x01 ‖ height ‖ left ‖ right)`, so a leaf can never pose as an inner node (or the reverse), and each event is bound to its position.
* **Inclusion proof:** proves event k is in the log of size n with at most ⌈log2 n⌉ hashes (20 for a million events).
* **Consistency proof:** proves the log of size n only *grew* from the log of size m. An auditor who saved an older root catches a server that rewrote history or showed different histories to different auditors (split view).
* **RFC 9162-shaped:** the tree shape and the proof algorithms are those of RFC 9162 (Certificate Transparency v2), and are tested against a literal implementation of the RFC's definitions. The hashes are the v2 spec's BLAKE3 formulas, so the proofs are not byte-compatible with RFC 9162 logs.
* **Verifiers need no access to the log:** `VerifyInclusion` and `VerifyConsistency` take only the proof, the event and the root(s).
* As in RFC 9162, a root commits to its tree size only once the pair (size, root) is signed. Signed tree heads are part of Module II.

**Run the proof:**
```bash
cd 04-data-systems/mmr
go run ./cmd/mmr-demo          # proofs, tamper and split-view detection, crash + bit-rot recovery, real disk, 1,000,000 leaves
go test ./... -v               # BLAKE3 vectors, proofs vs. RFC 9162, storage, 1,000-seed fault injection
go test . -run xxx -bench . -benchmem
```

Measured on a dev laptop (Windows 11, Go 1.27.4), 1,000,000 leaves of 200-byte events:

| | |
|---|---|
| Append (hash + tree update) | 2.1–2.5 s, about 400,000–475,000 events/s |
| Build one inclusion proof | 7.5–8.9 µs, longest 20 hashes |
| Build one consistency proof | 7–8 µs, longest 21 hashes |
| BLAKE3 (pure Go, no SIMD) | about 150 MB/s |

**Milestone 4: the MMR inside LogSentinel**

PostgreSQL stays the source of truth (making the tree authoritative is Module II). After an ingest commits, its events are appended to **one global tree** (all streams, one sequence of leaves) through the lock-free appender, and each leaf is recorded in a new table `mmr_leaves` (leaf index, stream, seq, leaf hash). The tree lives in `$LS_DATA_DIR/mmr`.

* **Leaf bytes:** each event field is length-prefixed (stream, seq, event id, time, actor, action, severity, canonical payload), so no two different events can encode alike; `leaf = BLAKE3(0x00 ‖ index ‖ those bytes)`.
* **Never breaks ingest:** if the tree append fails after the database commit, the ingest still succeeds; the failure is counted in `/v1/stats` (`mmr.append_failures`) and fixed at the next start.
* **Startup reconciliation** (reported in `/v1/stats` → `mmr.startup`):
  1. a damaged or foreign tree directory is renamed to `mmr.broken-*` and rebuilt;
  2. a **lost disk** (e.g. Render's free plan wipes it on every restart) is rebuilt from the stored leaf hashes in `mmr_leaves`, giving the same root;
  3. leaves committed to the tree but missing from `mmr_leaves` (crash in between) are written back;
  4. events with no leaf yet (a failed append, or data from before Module I) are appended.
* **The Forensics Lab** keeps working: tampering with an event in PostgreSQL makes `/v2/leaf` report `matches: false`; resetting a demo stream deletes its events, but their leaves stay in the append-only tree.
* **One app instance per database:** the tree lives on that instance's disk.

| Endpoint (scope `audit`) | Returns |
|---|---|
| `GET /v2/tree/head` | `{size, root}` |
| `GET /v2/proof/inclusion?seq=k[&tree_size=n]` | leaf hash, audit path, root of size n (default: current) |
| `GET /v2/proof/consistency?first=m[&second=n]` | proof that size n extends size m, both roots |
| `GET /v2/leaf?stream_id=&seq_no=` | the event's leaf index and hash, its leaf bytes, `matches` (does the stored event still hash to its leaf?) |

**Independent auditor** ([`cmd/mmr-audit`](03-backend/logsentinel/cmd/mmr-audit)): trusts nothing the server says; it saves the head it saw and, on the next run, checks with a consistency proof that the log only grew (a rewrite or a split view fails), proves one event's inclusion, and recomputes the event's leaf hash itself:
```bash
cd 03-backend/logsentinel
export LS_AUDIT_KEY=dev-analyst-3a9f2c71e0b4d658        # dev key with the audit scope
go run ./cmd/mmr-audit -stream demo-auth -seq 5          # run it again after new events, or after a Lab tamper
```
Live run against the Docker app (182 existing events caught up into the tree on first start):

| Step | Auditor result |
|---|---|
| First run | event `demo-auth #5` = leaf 6, inclusion VALID (8 hashes), event VALID; head saved |
| Lab "attack simulation" adds 184 events, run again | consistency VALID: the log only grew from 182 to 366 leaves (9 hashes); inclusion VALID |
| Lab tamper: actor of `demo-auth #5` changed `erin` → `mallory` in PostgreSQL | inclusion still VALID, event **TAMPERED**, exit code 1 |

Integration tests (separate test database): leaves recorded and correct for every ingested event; 8 concurrent ingests produce rows that tile `[0, size)`; a new empty data directory rebuilds the same root; a failed append is caught up on restart; proofs verify client-side; a tampered event reports `matches: false`; bad parameters get 400; no credentials get 401.

## v2 Module II: distributed ingestion (complete: milestones 1-4)

Module II removes v1's static agent secrets, single-process replay cache and PostgreSQL/segment dual write, so the ingest tier can run as several stateless nodes. Design: [`docs/superpowers/specs/2026-11-30-module-ii-distributed-ingest-design.md`](docs/superpowers/specs/2026-11-30-module-ii-distributed-ingest-design.md).

**Milestone 1 (done): forward-secure Ed25519 agent keys.** Code: [`sigauth/ratchet.go`](01-cybersecurity/sigauth/ratchet.go), [`sigauth/edverify.go`](01-cybersecurity/sigauth/edverify.go), [`internal/hlc`](03-backend/logsentinel/internal/hlc), [`internal/store/agents.go`](03-backend/logsentinel/internal/store/agents.go), endpoint `POST /v2/logs/ingest`.

* An agent signs with one Ed25519 key per **epoch** and moves to the next one every **60 s or 100,000 events**: `K(i+1) = HKDF-SHA256(K(i), epoch_salt)`, and `K(i)` is overwritten with zeros. Someone who steals today's key can derive later keys, never earlier ones.
* The server stores no agent secret, only public keys. Before wiping a key, the agent signs an announcement of the next public key with it; the server checks that chain and stores it in PostgreSQL (`agent_epochs`), which every API node shares. Epoch 0's public key is enrolled in the keyring (`"agents"` in `keys.dev.json`).
* A request under a closed epoch is refused (`closed_epoch`), with a 5 s grace for requests already in flight when the agent rotated. A key used past 60 s + 10 s or past 100,000 events is refused (`epoch_expired`, `epoch_exhausted`). Two different successor keys signed by the same key prove that key leaked (`epoch_equivocation`).
* The clock check `|T_server − T_client| ≤ 30 s` runs **before** any signature verification, so a flood of junk costs no Ed25519 work. The server clock is a Hybrid Logical Clock, so it never goes backwards. Then the signature, then the replay gate (120 s window, in Valkey since milestone 2).
* Every v2 event records the epoch that signed it (`payload._ls.epoch`), and may be backdated at most 15 minutes (the spec's longest out-of-order delay). v1 HMAC ingest keeps working unchanged.

Try it against the running app:

```bash
cd 03-backend/logsentinel
go run ./cmd/agent -v2 -mode load -n 100 -stream demo-v2            # epoch 0
go run ./cmd/agent -v2 -rotate -mode load -n 100 -stream demo-v2    # rotates: epoch 1, epoch 0 closed
go run ./cmd/agent -v2 -claim-epoch 0 -stream demo-v2               # thief with the epoch-1 key claims epoch 0
curl -H "Authorization: Bearer dev-analyst-3a9f2c71e0b4d658" localhost:8080/v2/agents
go run ./cmd/agent -keygen                                         # a real seed + the public key to enrol
```

Live run against the Docker app: two runs of 100 events (epoch 0, then epoch 1 after `-rotate`); epoch 0 was closed when epoch 1 was stored. The thief signing with the stolen epoch-1 key and claiming epoch 0 got **HTTP 401 `closed_epoch`**. With the same stolen key, claiming the current epoch 1 was accepted: a stolen *live* key works until the agent rotates, and that event is stamped `epoch 1`. Forward security covers the closed epochs, which is what the spec asks for.

**Milestone 2 (done): the replay gate in Valkey.** Code: [`internal/replay`](03-backend/logsentinel/internal/replay) ([`replay.lua`](03-backend/logsentinel/internal/replay/replay.lua), a small RESP client, no new dependency). `docker compose up` now starts a Valkey container; `LS_VALKEY_ADDR` points the app at it (unset: the in-process gate, correct for a single instance such as the Render free plan).

* 16 partitions (by hash of agent+nonce), each split into 10 s time buckets; the current bucket and the 12 before it are checked, so a nonce is remembered for at least 120 s. Each time bucket is a **Cuckoo filter** (4,096 buckets × 4 slots, 32-bit fingerprints) stored as a Valkey string, expiring after 150 s.
* One Lua script checks every live bucket and inserts, **atomically** inside Valkey: two API nodes racing the same nonce, exactly one gets in.
* "Bloom-backed": a fingerprint the cuckoo table cannot place after 500 relocations goes into a Bloom filter for that bucket, so the gate never forgets a nonce when a filter fills up.
* Valkey unreachable, or out of memory (`noeviction`): ingest fails closed with **503 `replay_gate_unavailable`**, never open.

```bash
go run ./cmd/agent -v2 -replay -stream demo-v2     # one genuine request, then the identical bytes again
docker exec logsentinel-valkey-1 valkey-cli --scan --pattern 'rg:*'
```

Live run: genuine request HTTP 201, the identical bytes replayed **HTTP 401 `replayed_nonce`**; `/v2/agents` shows `"backend":"valkey"`, `replays_blocked: 1`.

Tests against a real Valkey (`LS_TEST_VALKEY_ADDR=127.0.0.1:6380`, each test in its own key prefix): admit once then replay refused; **64 goroutines on two gates racing one nonce, 20 rounds: exactly 1 admitted each round**; remembered at 10 s, 60 s and 120 s, admitted again at 135 s; a deliberately tiny filter overflowed 236 of 300 inserts into Bloom and none of the 300 was forgotten; **0 false positives in 4,000 fresh ids**; unreachable Valkey is an error (fail closed). API integration: a request captured from node A and replayed to node B (sharing only Valkey and PostgreSQL) is refused.

Milestone 1 tests: 15 in `sigauth` (HKDF derivation, rotation at 60 s and at 100,000 events, old key zeroed, the clock check making 0 signature checks, stolen key against closed epochs, the 5 s grace, replay, tampered body, equivocation, expired and exhausted epochs, bad announcements, state save and restore); 4 in `hlc` (monotonic when the wall clock steps back, drift bound, unique concurrent timestamps); 7 API integration tests on the test database (rotation end to end, theft, the clock check before signature with a 45 s skewed client, replay, backdating, **two API nodes sharing only PostgreSQL**, the `/v2/agents` endpoint). `-race` clean on Linux for `sigauth` and `hlc`.

**Milestone 3 (done): the MMR log is the source of truth; PostgreSQL is a projection; three stateless API nodes.** Code: [`internal/store/ingest.go`](03-backend/logsentinel/internal/store/ingest.go), [`logstate.go`](03-backend/logsentinel/internal/store/logstate.go), [`projector.go`](03-backend/logsentinel/internal/store/projector.go), [`internal/api/cluster.go`](03-backend/logsentinel/internal/api/cluster.go), [`deploy/nginx-lb.conf`](deploy/nginx-lb.conf); a `BeforeCommit` hook in [`mmr/appender.go`](04-data-systems/mmr/appender.go).

* **Write path:** the log node sequences a batch (dedup, per-stream seq, v1 hash chain), then Module I's lock-free appender commits it: its committer writes the batch's WAL record (full events + the Idempotency-Key response) and fsyncs it, **then** commits the leaves. The client is acknowledged only after both. No dual write any more.
* **Projector:** reads WAL records after `projection_state.wal_seq` and applies them to PostgreSQL (events, stream heads, idempotency responses, `mmr_leaves`) and the segment files **in one transaction that also advances `wal_seq`**: every record is applied exactly once, however often the node crashes or restarts. Reads on the log node wait for what was already acknowledged (read-your-writes); measured lag in the live run: 0 records.
* **Crash recovery:** a WAL record whose leaves never reached the tree (crash between the two fsyncs) is re-appended at startup; a lost data directory re-bases on PostgreSQL (Module I rebuild).
* **Roles:** `LS_ROLE=all` (log node, default, and what Render runs), `LS_ROLE=api` (stateless: clock window, Ed25519/HMAC, Valkey replay gate, validation, then forwards to the log node over `/internal/v2/commit`, signed with a shared key), `LS_ROLE=verifier` (milestone 4). `docker compose up` runs the log node, **api1, api2, api3** and an nginx entry point on **http://localhost:8090** that spreads ingest round-robin.
* Contract change from Module I: when the log cannot take an append, the ingest is now **refused (500)**, never acknowledged with the events only in PostgreSQL.

Live run (Docker, through the load balancer): 600 v1 + 300 v2 events, requests spread 10 / 10 / 11 over api1–3; a replayed request rejected (`replayed_nonce`) by whichever node got it; stream `demo-cluster` head 901, chain valid; projection lag 0.

Tests: three API nodes taking 30 concurrent batches of one stream, each retried with the same Idempotency-Key through a **different** node → every batch served, every retry replayed, 150 rows, seq 1–150 with no gap, chain valid; projector stopped → ingest still acknowledged, PostgreSQL empty, then two restarts → applied exactly once; log down → 500, nothing materialized, retry after restart writes once; WAL records reach `BeforeCommit` in leaf order and before the tree; a failed WAL write leaves the tree untouched.

**Milestone 4 (done): checkpoint anchors with a 3-of-4 verifier quorum, and divergence bisection.** Code: [`internal/checkpoint`](03-backend/logsentinel/internal/checkpoint), [`internal/store/xorlog.go`](03-backend/logsentinel/internal/store/xorlog.go), [`internal/api/checkpoints.go`](03-backend/logsentinel/internal/api/checkpoints.go).

* The log node keeps the XOR of the committed `entry_hash` of leaves `0..i` for every leaf (`xor.bin`, written in the same commit as the WAL). Every **1,000 leaves** it proposes `{size, MMR root, log XOR}`.
* Each of **4 verifier nodes** (`LS_ROLE=verifier`, own Ed25519 key) checks the proposal against PostgreSQL **by itself**: it rebuilds the MMR root from the leaf hashes in `mmr_leaves`, and has PostgreSQL compute the XOR of the materialized `events.entry_hash`. It signs only if both match the log. **3 of 4 signatures (2f+1, f = 1)** make an anchor (`GET /v2/checkpoints`). Ruling: a quorum certificate of individual Ed25519 signatures, not a threshold-signature scheme; any holder of the 4 public keys can check it.
* `GET /v2/divergence`: binary search over leaf ranges comparing the log's XOR (O(1) from `xor.bin`) with PostgreSQL's (computed inside PostgreSQL, no rows transferred): one round trip per halving, **about log₂N round trips** to the first divergent leaf, reported with its stream and seq, and whether a signed anchor already covered it.

Test (test database, 37,263 leaves): anchors formed up to 36,000 with exactly 3 valid signatures; **a Byzantine verifier signing with an unregistered key was rejected** and the quorum still formed; with two verifiers stopped, no anchor formed; one event deleted from PostgreSQL behind the log's back was found at its exact leaf **in 16 round trips** (≤ log₂N + 1), flagged as already covered by a quorum-signed anchor.

Live run (Docker, 4 verifier containers): anchors at 1,000 and 2,000 leaves, each with 3 valid signatures; the Lab deleted `demo-live-auth #7` from PostgreSQL and `/v2/divergence` found it at leaf 1,795 **in 12 round trips over 2,963 leaves (23 ms)**, flagged as already anchored.

Limits, stated plainly: the log node is a single writer (replicating the log itself is not part of this module); `xor.bin` and the WAL live on the log node's disk, so on Render's free plan (ephemeral disk, one instance) they are rebuilt from PostgreSQL at each start, and events acknowledged but not yet projected when the disk is wiped would be lost (projection lag is normally milliseconds; a graceful shutdown applies everything first). The XOR check covers `entry_hash` values (rows deleted or re-hashed); a row whose content was edited without re-hashing is caught by the v1 chain verify and by `/v2/leaf`.

## v2 Module III: out-of-order streaming anomaly engine

Code: [`internal/stream`](03-backend/logsentinel/internal/stream) (standard library only). In the app, the log node feeds every event into it once PostgreSQL holds it; `GET /v2/detections` (read scope) shows the watermark, kill chains, heavy hitters and late-shipping reports.

* **Event-time watermark:** a t-Digest ([`tdigest.go`](03-backend/logsentinel/internal/stream/tdigest.go)) of lateness (ingest − occurred); watermark `W = now − min(P99.5 lateness, L)`, `L = 300 s`. When W passes the end of a second, the window `[end − 5 min, end)` is evaluated.
* **Late arrivals:** an event behind W but within L corrects windows already emitted: a **retraction** of the old result and the corrected one, or a late alert if it pushed a window over the threshold. An event more than L behind is still counted (the ring keeps 17 minutes of event time) **and** reported as delayed shipping, so shipping logs 6 minutes late cannot slip under a 5-minute window.
* **Heavy hitters:** per 1-second event-time bucket, a **Space-Saving min-heap (k = 512)** whose newcomers are bounded by a **Count-Min Sketch (4 rows × 2¹⁶)**; a **segment tree** over the 1,024-bucket ring merges bucket summaries (mergeable summaries), so any window is O(log n) node merges. Every count is reported with guaranteed bounds `[lower, upper]`; alerts fire on the lower bound, so they are never false positives, and any key above N/k is never missed. Memory depends on k and the ring, not on how many IPs a botnet rotates through.
* **Kill-chain automata:** signatures such as `auth.login[outcome=failure]>=10 -> auth.login[outcome=success] -> iam.role.grant -> data.export within 1h` compile to a symbolic finite automaton (predicate-labelled transitions, benign events self-loop) with per-actor registers holding event times. Matching is on **event time**, so steps arriving out of order across different streams still complete the chain, with the same result for any arrival order. Registers are capped (20,000): first-step events (failed logins) are counted in a Count-Min Sketch and an actor gets a register only at its 5th, keeping the earlier count as a prior, so a botnet's millions of one-off user names never take one; eviction drops expired and low-evidence actors first (see section 6).

Tests ([`sketch_test.go`](03-backend/logsentinel/internal/stream/sketch_test.go), [`engine_test.go`](03-backend/logsentinel/internal/stream/engine_test.go)), all against exact answers:

| Check | Result |
|---|---|
| t-Digest P50 / P90 / P99 / P99.5 vs exact, 1,000,000 values | within 1% (P99.9 was 4.65% off; the watermark uses P99.5) |
| Count-Min Sketch | never undercounts; mean overcount 0.002 |
| Space-Saving, 8 parts merged | every bound holds for every key; no key above N/k lost |
| Botnet flood: 600,000 failed logins, 500,000 rotating IPs, out of order by up to 290 s | the one real source (IP and user) reported, **no false positives**, **45 MiB live heap** |
| Retractions | late events within L: retract + update; a window pushed over the threshold: late alert; a burst shipped 6 minutes late: reported and still caught by the threshold |
| Kill chains: 200 real chains + 200 decoys (no export, wrong order, 9 failures) in 200,000 noise events, arrival delayed up to 290 s | **200/200 found once (100% recall), 0 decoys**; 31 chains completed by an out-of-order event |
| One core, 2,000,000-event flood mix, `GOMEMLIMIT` 56 MiB | **383,038 events/s** (spec: 250,000), **peak sampled heap 40 MiB** (spec: 64 MiB) |

Live run (Docker): the Lab attack story sent through the three API nodes; the engine reported **admin's kill chain** (36 failed logins → success → `iam.role.grant` → `data.export`, 9 minutes, completed out of order) and reported the story's back-dated events as delayed shipping.

## v2 Section 6: deterministic simulation & chaos suite

Code: [`internal/dst`](03-backend/logsentinel/internal/dst), report: `go run ./cmd/dst` (in `03-backend/logsentinel`; replay one case with `-only disk -seed 42`). Modelled on FoundationDB's simulation: network, disk and clocks are simulated, and every random choice comes from one seeded PRNG on a single-threaded event queue, so a seed replays the same run (checked: same-seed runs give equal trace digests, and two separate processes print byte-identical results).

Running for real inside the simulation: Module I's DiskTree and pagestore with parity, on a simulated disk that tears 512-byte sectors and flips bits; Module II's Ed25519 ratchet agents, verifier, epoch rules and replay gate; MMR proofs; Module III's engine. Modelled: the log node's sequencing and write-ahead protocol (the same rules as `internal/store`, over the simulated disk instead of PostgreSQL and OS files, on one thread; the appender's concurrency is covered by Module I's `-race` tests) and the network.

| Fault class | Pass criterion (spec) | Result |
|---|---|---|
| Torn disk & bit rot, 1,000 seeds | zero acknowledged events lost; unacknowledged tail truncated; bit rot repaired from parity within 50 ms | 686,126 acknowledged events, **0 lost**; 1,000 commits cut by power loss (873 kept whole, 127 rolled back cleanly); torn WAL tails truncated; 1,709 pages rotted while serving reads, **all accounted for** (1,513 repaired on the read path, 196 by the restart scrub); **slowest repair 1.5 ms** |
| Asymmetric partition, 300 seeds (one of 3 API nodes cut from the log both ways, from the log's acks only, or from its clients; clients ±45 s skewed; identical and mutated retries) | zero duplicate sequence numbers; linearizable MMR roots; consistency proofs across healed partitions | 98,101 events stored **exactly once**, sequences gap-free; 572 messages dropped and retried through other nodes; mutated retries refused (idempotency conflict) or deduplicated; 623 clock corrections; 1,052 key rotations; **21,273 consistency proofs** between the 21,600 signed heads clients saw |
| Equivocation / split view, 1,000 seeds | auditors exchange gossiped heads and prove equivocation in O(log N) hashes | **699 split views proven**: two signed heads + two inclusion proofs at the exact fork leaf, **≤ 26 hashes**, ≤ 14 rounds; 301 honest logs, 0 accused; tampered evidence rejected |
| Telemetry flood: **10,000,000** brute-force events (random IPv4 sources, 5 million user names, Δt ∈ [−290 s, 0]) + legitimate traffic + 300 kill chains | heap ≤ 64 MiB; 100% kill-chain recall; P99 ingest latency < 15 ms | **300/300 chains, 0 false**; **peak heap 41 MiB** (GOMEMLIMIT 56 MiB); **P99 2.1 ms** per 256-event micro-batch (an upper bound per event: the Windows clock is too coarse for one 3 µs call); 339,530 events/s on one goroutine |

What the simulation found and what was fixed:

* An agent that corrects a fast clock backwards rotates its key late, and the server rightly refuses the key (`epoch_expired`). Agents now rotate on that answer (simulation and `internal/client`).
* Under a flood of millions of one-off user names, the 50,000 kill-chain registers churned and real chains were evicted (175/300 at 1 million events). Fix: first-step events are counted in a Count-Min Sketch and an actor gets a register only at its 5th (its earlier count is kept as a prior); registers capped at 20,000, low-evidence actors evicted first. Trade-off: a sketch overestimate can only add a false positive near the threshold (e.g. 9 failures counted as 10), never a miss.
* Module I's simulated disk spent its random numbers in map order on a power cut, so a seed did not replay exactly across processes; it now walks files in sorted order.

## v2 Module IV: out-of-order sliding window quantile

The v2 spec replaces the LeetCode 239 exercise (sliding window maximum, which assumes events arrive in time order) with an exact streaming statistic for events that arrive **out of order**. Code: [`internal/algo/quantile.go`](03-backend/logsentinel/internal/algo/quantile.go) and [`btree.go`](03-backend/logsentinel/internal/algo/btree.go). Design: [`docs/superpowers/specs/2026-11-30-module-iv-window-quantile-design.md`](docs/superpowers/specs/2026-11-30-module-iv-window-quantile-design.md).

**What it computes.** Events `(t, v, id)` arrive in any order (t in ms, score v in [0, 10^9]). After every arrival the watermark is `Wmax = max(t seen) − L` and the window is `[Wmax − W, Wmax]`, both ends inclusive. For the events in the window it reports the **maximum score**, the **lower median** (the ⌊(m−1)/2⌋-th smallest) and **how many scores exceed 2 × median**. An empty window reports `max = −1, median = −1, count = 0`. `Retract(id)` removes an event. All arithmetic is integer.

**How.** Each event is *pending* (newer than the watermark), *active* (inside the window) or gone (older than the window; the watermark never moves back, so it is deleted for good).
* Scores: a **counted B-tree** (up to 64 keys per node, each internal node stores the size of every child) gives max, k-th smallest and "how many ≤ x" in O(log K), worst case.
* Times: two **min-heaps** (pending, active); the watermark only ever needs the oldest of each. Retractions use lazy deletion, and a heap is rebuilt when its stale entries outnumber live ones, so memory stays O(K).
* Ids: an open-addressing hash table of (hash, slot) for duplicate detection and retraction. A repeated id is caught while the earlier event is still live; remembering every id ever seen would cost O(N) memory.

Every event is inserted, moved and deleted at most once: **O(N log K) time, O(K) memory**, K = events still pending or in the window.

**Run the proof:**
```bash
cd 03-backend/logsentinel
go run ./cmd/quantile-demo                          # walkthrough, brute-force cross-check, 1e6 timing
go test ./internal/algo/ -v                         # all algorithm tests
go test ./internal/algo/ -run xxx -bench Quantile -benchmem
```

Measured on a dev laptop (Windows 11, Go 1.27.4), 1,000,000 events, limit 1.5 s:

| Scenario | Time |
|---|---|
| Production shape: W = 5 min, L = 5 min, 15% of events up to 15 min late | 339–433 ms |
| Worst case: whole stream inside the window (K = 1,000,000), random arrival order | 0.86–1.12 s |
| Per event (benchmark, production shape) | ~350–370 ns, 0 allocations |

A treap was tried first: 5.1 s in the worst case, because each of ~28 levels per walk is a cache miss at K = 10^6. The B-tree is about 4 levels deep for the same data.

## Design notes

* **Why two stores?** PostgreSQL gives search, constraints and transactional heads. The segment files are an independent, append-only copy laid out for sequential scans. An attacker has to forge both consistently, and the cross-check catches any divergence.
* **Ordering and consistency:** a per-stream lock plus `SELECT … FOR UPDATE` on the head gives a total order. Segment frames are fsynced *before* `COMMIT` and truncated if the commit fails. A startup reconcile handles a crash in between.
* **Throughput:** appends to one stream are serialized by design (a chain is a total order), so reported p95 latency includes queueing under bursts. Different streams ingest in parallel.
* **Limits and next steps:** see [the threat model](01-cybersecurity/THREAT-MODEL.md). The next step is external anchoring of signed head hashes, which defends against whole-history rewrites.
