# LogSentinel threat model

Asset: an audit log that must stay **authentic** (only real agents wrote it), **complete** (nothing removed) and **unaltered**, even against someone with database or disk access.

| # | Threat | Control | Where | Proven by |
|---|--------|---------|-------|-----------|
| 1 | Forged events from an unauthenticated client | HMAC-SHA256 over method, URI, timestamp, nonce, Idempotency-Key and SHA-256(body); constant-time compare | `sigauth/verify.go` | `TestAttackScenarios`, Lab: *Forged signature* |
| 2 | Body or header modified in transit | Every one of those fields is inside the signed string | `sigauth/sign.go` | Lab: *Body altered in transit*; tests *swapped idempotency key*, *path changed* |
| 3 | Replay of a captured request | ±5 min skew window plus a single-use nonce cache (TTL = 2× skew, bounded, fails closed when full) | `sigauth/verify.go` | `TestReplayRejectedButRetryAccepted`, Lab: *Replay* |
| 4 | Duplicate writes from client retries | `Idempotency-Key` (namespaced per credential) with request-hash check; per-event `UNIQUE(stream_id, event_id)` | `store/ingest.go` | `TestConcurrentSameIdempotencyKey` (25 racing requests → 1 write) |
| 5 | Idempotency key reused to smuggle a different payload | Stored request hash must match, otherwise 422 | `store/ingest.go` | Lab: *Key reuse* |
| 6 | Stolen ingest credential used to read or erase evidence | Scopes: `ingest` / `read` / `audit` / `lab`. Ingest keys cannot read; bearer tokens cannot write | `sigauth/keys.go`, `api/server.go` | Lab: *Scope abuse* |
| 7 | Insider edits or deletes rows in PostgreSQL | SHA-256 hash chain; JSONB copy checked against the hashed canonical payload; head pointer check catches tail deletion | `chain/`, `store/verify.go` | `TestTamperModesAreDetected` |
| 8 | Attacker edits segment files and recomputes the CRC | Independent chain walk over the segments plus cross-check against Postgres | `segstore/`, `store/verify.go` | Lab tamper mode *segment* |
| 9 | Hash pre-image ambiguity (`a|b` + `c` vs `a` + `b|c`) | Field grammars forbid `|`; the payload is last and JSON-escaped | `api/ingest.go` | validation test |
| 10 | JSON parser differentials (duplicate keys, number spelling) | Canonical JSON rejects duplicate keys, normalises numbers and caps depth | `canon/` | `canon_test.go` |
| 11 | Oversized or abusive requests | 1 MiB body, 500 events, 16 KiB payload, header and read timeouts | `api/` | — |
| 12 | Browser-side attacks on the workbench | Strict CSP, `X-Frame-Options: DENY`, nosniff, no cookies (bearer header, so no CSRF) | `api/server.go` | — |

## Known limits (honest scope)

* **Whole-history rewrite.** An attacker who controls the database *and* the segment files *and* recomputes every hash from the tampered record onwards (including the stream head) cannot be detected from the inside. Mitigation: periodically publish the signed head hash to an external witness (e.g. a WORM bucket, a transparency log or a ticket). The head hash is shown in the UI for this reason.
* The nonce cache is in-process. With several API replicas it must move to a shared store (Redis or a Postgres table).
* `config/keys.dev.json` holds development secrets. Production keys belong in a secret manager and should be rotated.
* No TLS termination in the app itself; run it behind a TLS proxy or load balancer.
