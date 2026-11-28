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
| [`01-cybersecurity/sigauth`](01-cybersecurity/sigauth) | HMAC-SHA256 request signing, skew window, nonce replay cache, RBAC scopes. [Threat model](01-cybersecurity/THREAT-MODEL.md) |
| [`02-frontend`](02-frontend) | React + TypeScript workbench: live stream, spike timeline, chain verifier, Forensics Lab |
| [`03-backend/logsentinel`](03-backend/logsentinel) | Go API (`pgxpool`), ingest pipeline, hash chain, forensics engine, simulated agent |
| [`04-data-systems/segstore`](04-data-systems/segstore) | Append-only segmented log: CRC32C frames, sparse offset index, sealing, torn-write recovery |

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
| `sigauth` | altered body, wrong secret, swapped idempotency key, changed path, stale and future timestamps, unknown key, replay vs. legitimate retry, scope separation, nonce cache expiry and capacity |
| `segstore` | segment rolling and sealing, sparse-index lookups across segments, reopen and recover, torn-write repair, rollback limited to the active segment, CRC catches bit rot but not forgery |
| `canon`, `chain` | order and whitespace invariance, duplicate-key rejection; tamper detection for altered, deleted, reordered and re-hashed records |
| `algo` | sliding-window, merge and interval routines, cross-checked against brute force on random inputs |
| `forensics` | rule regressions (private-IP churn is not "IP hopping"; a token only explains incidents involving its owner) |
| `api` (integration) | ingest across 4 segments; every tamper mode caught at the exact seq; **25 concurrent requests with the same Idempotency-Key → exactly 1 write**; all 9 lab scenarios; detection of the full attack story; crash recovery (orphan frame rolled back, lost segment dir back-filled) |

Measured on a dev laptop (Windows 10, Postgres in Docker):
* ingest: **~1,950 events/s** from the agent (10,000 events, 8 workers, batches of 200, every batch fsynced)
* full chain verification of a **10,000-record** stream across **10 segment files**, re-hashing every record in *both* stores and cross-checking them: **~0.86 s** (Postgres walk 585 ms, segment walk 208 ms)
* anomaly analysis (all rules plus k-way merge) over ~4,200 events: **~6 ms**

## Design notes

* **Why two stores?** PostgreSQL gives search, constraints and transactional heads. The segment files are an independent, append-only copy laid out for sequential scans. An attacker has to forge both consistently, and the cross-check catches any divergence.
* **Ordering and consistency:** a per-stream lock plus `SELECT … FOR UPDATE` on the head gives a total order. Segment frames are fsynced *before* `COMMIT` and truncated if the commit fails. A startup reconcile handles a crash in between.
* **Throughput:** appends to one stream are serialized by design (a chain is a total order), so reported p95 latency includes queueing under bursts. Different streams ingest in parallel.
* **Limits and next steps:** see [the threat model](01-cybersecurity/THREAT-MODEL.md). The next step is external anchoring of signed head hashes, which defends against whole-history rewrites.
