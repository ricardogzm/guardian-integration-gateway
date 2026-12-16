# Guardian Integration Gateway

A secure middleware service that sits between users and an external AI provider. It strips PII from every message before the AI sees it, keeps an encrypted audit trail, and uses a circuit breaker so a failing AI provider cannot slow the service down.

**Stack:** Node.js 24, Express 5, TypeScript (run natively by Node, no build step), Zod. Docker + Compose.

## Quick start

```sh
echo "AUDIT_ENCRYPTION_KEY=$(openssl rand -base64 32)" > .env   # see .env.example for other options

docker compose up -d --build
./scripts/demo.sh            # guided walkthrough of every requirement (needs curl + jq)
```

Without Docker: `npm ci && AUDIT_ENCRYPTION_KEY=$(openssl rand -base64 32) npm start`.

Run the tests: `npm test` (91 tests). Typecheck: `npm run typecheck`.

## The endpoint

`POST /secure-inquiry`

```sh
curl -X POST localhost:3000/secure-inquiry \
  -H 'content-type: application/json' \
  -d '{"userId":"user-42","message":"I am jane@example.com, card 4111 1111 1111 1111, SSN 123-45-6789"}'
```

```json
{
  "requestId": "28855f32-9c27-429d-9f9c-169cdc2a19a7",
  "redactedMessage": "I am <REDACTED: EMAIL>, card <REDACTED: CREDIT_CARD>, SSN <REDACTED: SSN>",
  "redactions": { "EMAIL": 1, "CREDIT_CARD": 1, "SSN": 1 },
  "outcome": "success",
  "answer": "Generated Answer"
}
```

| Situation | Status | `outcome` | `answer` | Latency |
| --- | --- | --- | --- | --- |
| AI answered | 200 | `success` | `Generated Answer` | ~2 s |
| AI failed or timed out | 502 | `upstream_error` | `Service Busy` | ~2 s |
| Circuit open | 503 + `Retry-After` | `circuit_open` | `Service Busy` | ~1 ms |
| Bad input | 400 | | | ~1 ms |

Other routes:

- `GET /health`: circuit state, consecutive failures, time until retry.
- `POST /__mock/ai-mode` `{"mode": "success" | "failure" | "random" | "hang"}`: flips the mock AI at runtime for demos. Only exists when `ENABLE_MOCK_CONTROLS=true`.

## How it works

```
request ─▶ validate ─▶ 1. sanitize ─▶ 2. circuit breaker ─▶ mock AI (2 s)
                            │                  │
                            ▼                  ▼
                      3. audit log  ◀── outcome (success / upstream_error / circuit_open)
                 (original: AES-256-GCM, redacted: plaintext)
```

Code map:

| File | Role |
| --- | --- |
| [`src/sanitizer.ts`](src/sanitizer.ts) | Step 1. PII redaction |
| [`src/mockAiClient.ts`](src/mockAiClient.ts) | Step 2. Mock AI, `setTimeout` of 2 s |
| [`src/circuitBreaker.ts`](src/circuitBreaker.ts) | The twist. CLOSED / OPEN / HALF_OPEN state machine |
| [`src/fieldCipher.ts`](src/fieldCipher.ts) + [`src/auditLog.ts`](src/auditLog.ts) | Step 3. Encryption and the JSON file "database" |
| [`src/inquiryService.ts`](src/inquiryService.ts) | Runs steps 1-3 in order |
| [`src/app.ts`](src/app.ts) | HTTP layer: validation, status codes, error handling |

### Step 1: Sanitizer

Replaces emails, credit cards and SSNs with `<REDACTED: EMAIL>`, `<REDACTED: CREDIT_CARD>` and `<REDACTED: SSN>`.

- **Fails closed.** Any 13-19 digits in a row are redacted as a card, Luhn-valid or not, whatever the grouping. A false positive costs a little context. A false negative sends PII to a third party. The known cost: a run of small numbers like `10 20 30 40 50 60 70` (14 digits) is redacted too.
- **Cards:** 13-19 digits with or without separators between them, so every layout is covered (Visa 4-4-4-4, Amex 4-6-5, Diners 4-6-4, 19-digit) and none is half-redacted. A separator is up to two spaces, or one of `. / -` with optional spaces around it (`4111 - 1111`). Separators can be mixed.
- **SSNs:** `123-45-6789` with any of those separators, or any standalone run of exactly 9 digits (per the spec).
- **Emails:** Unicode letters allowed (`josé@example.com`, `user@münchen.de`), plus punycode TLDs and apostrophes (`o'connor@...`).
- **Order matters:** emails, then cards, then SSNs. So `123456789@x.com` is one email, not an SSN, and a card number is never half-matched as an SSN.
- **No ReDoS:** every quantifier is bounded and digit runs are anchored with lookarounds. A test feeds 50,000-character hostile strings and checks each runs in under 250 ms (actual: a few ms).
- **Unicode evasion:** input is NFKC-normalized (full-width `１２３`, non-breaking spaces), invisible characters are stripped (zero-width spaces, soft hyphens, BOM), and every Unicode dash and the minus sign become `-`. So `123–45–6789` and `123-\u200B45-6789` are caught. Side effect: emoji built with zero-width joiners (👨‍👩‍👧) reach the AI as separate emoji.
- **The length cap applies after normalization**, since NFKC can turn one character into 18.
- **Only the redacted text reaches the AI.** A test asserts this.

### Step 2: Mock AI call

`MockAiClient.generate()` resolves with `"Generated Answer"` after a `setTimeout` of 2 seconds. Its mode decides the outcome: `success`, `failure` (simulated upstream 500), `random`, or `hang` (never answers). Every call also has a timeout (`AI_TIMEOUT_MS`, default 5 s) via `AbortSignal`, and a timeout counts as a failure. Without it, a hung provider would hang the gateway and never trip the breaker.

### Step 3: Audit log

Each request appends a record to `data/audit-log.json`:

```json
{
  "id": "28855f32-...",
  "timestamp": "2026-12-16T03:06:28.833Z",
  "userId": "user-42",
  "originalMessage": { "alg": "aes-256-gcm", "keyId": "0a8bcc9e83312ec9", "iv": "...", "tag": "...", "ciphertext": "..." },
  "redactedMessage": "Hi, I'm <REDACTED: EMAIL>. ...",
  "redactions": { "EMAIL": 1, "CREDIT_CARD": 1, "SSN": 2 },
  "aiOutcome": "success",
  "latencyMs": 2010
}
```

- **AES-256-GCM**, a fresh random IV per record, full 16-byte auth tag enforced. (By default Node accepts a tag cut to 4 bytes, which makes forgery feasible. Decryption rejects that.)
- **The record's other fields are bound in as associated data (AAD):** `id`, `timestamp`, `userId`, `redactedMessage`, `aiOutcome`. Editing any of them in the file, or copying a ciphertext into another record, makes decryption fail. Tampering shows.
- **`keyId`** is a SHA-256 fingerprint of the key, ready for key rotation. The key itself is never stored; it comes from `AUDIT_ENCRYPTION_KEY`. The service refuses to start unless the key is exactly 32 bytes of canonical base64 (`Buffer.from` silently ignores junk characters, so that is checked explicitly).
- **Safe writes:** appends go through a promise queue (no lost records under concurrency; a test fires 100 at once) and are written to a uniquely named temp file then renamed (atomic, so a crash cannot leave half a file). A failed write removes its temp file. A corrupt file is never overwritten.
- **Fail closed:** if the audit write fails, the request fails with 500. There is never an answer without an audit record.
- Every request is audited, including failures and circuit-open fallbacks. Requests rejected by validation are not.

Decrypt to check: `docker compose exec gateway node scripts/decrypt-audit.ts`. It exits non-zero if any record fails to decrypt.

### The twist: Circuit breaker

```
CLOSED ──3 failures in a row──▶ OPEN ──15 s (CIRCUIT_RESET_TIMEOUT_MS)──▶ HALF_OPEN
  ▲                                ▲                                       │
  └──────────trial succeeds────────┼───────────────────────────────────────┤
                                   └──────────trial fails──────────────────┘
```

- **CLOSED:** calls go through. A success resets the count, so only failures *in a row* trip it.
- **OPEN:** calls return `Service Busy` at once (about 1 ms) without touching the AI. `Retry-After` tells clients when to come back.
- **HALF_OPEN:** exactly one trial call goes through. Other calls still get the instant fallback until the trial settles.
- **Late results are ignored.** Each call is tied to the breaker state it was admitted in. A slow call that settles after a trip cannot close the breaker early, and cannot count as a failure after it has recovered.
- **Only AI failures count as "Service Busy".** An AI error or timeout is a 502 fallback. A bug in our own code is a 500 and is logged with its error chain, not passed off as a busy upstream.
- **One breaker for the whole service**, not per user. It protects the shared upstream dependency.

## Other security measures

- Strict input validation with Zod: unknown fields rejected, message length capped (`MAX_MESSAGE_LENGTH`, default 4000), body capped at 32 KB. `userId` is stored and logged in plaintext, so it must be an opaque id: letters, digits and `_ . : -` only (blocks log injection and emails), and it is rejected if the sanitizer finds PII in it (an SSN used as an id).
- Logs never contain message text, original or redacted. Only ids, counts, outcomes and timings. Errors return generic bodies.
- `helmet` security headers, `x-powered-by` off.
- Container: base image pinned by digest, non-root `node` user, read-only root filesystem, `noexec` tmpfs, memory and process limits, all Linux capabilities dropped, `no-new-privileges`, audit volume `chmod 700` and the file `0600`.
- Compose publishes the port on `127.0.0.1` only. The demo's mock-control endpoint has no auth, so it must not be reachable from the network. It is off by default outside Compose.
- Empty config values (`PORT=`) fall back to defaults instead of silently becoming `0`.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `AUDIT_ENCRYPTION_KEY` | (required) | 32 bytes, base64. `openssl rand -base64 32` |
| `PORT` | `3000` | |
| `AUDIT_LOG_PATH` | `./data/audit-log.json` | |
| `MAX_MESSAGE_LENGTH` | `4000` | |
| `MOCK_AI_MODE` | `success` | `success`, `failure`, `random`, `hang` |
| `MOCK_AI_DELAY_MS` | `2000` | |
| `MOCK_AI_FAILURE_RATE` | `0.5` | for `random` mode |
| `AI_TIMEOUT_MS` | `5000` | |
| `CIRCUIT_FAILURE_THRESHOLD` | `3` | |
| `CIRCUIT_RESET_TIMEOUT_MS` | `30000` (`15000` in Compose) | |
| `ENABLE_MOCK_CONTROLS` | `false` (`true` in Compose) | exposes `/__mock/ai-mode` |

## Known limits and next steps

- **Regex redaction has a ceiling.** It will not catch "john at example dot com", numbers spelled out in words, or PII split across lines. Next step: add an NER/ML detector (for example Microsoft Presidio) behind the same `sanitize()` interface, and keep the regexes as a fast first pass.
- **The JSON file** rewrites the whole array on every append, and its write queue is per process. Fine for a mock. In production: an append-only store (Postgres, or a WORM log) with hash-chained records for tamper evidence.
- **The circuit breaker is in memory**, so each replica has its own. Fine, and often what you want, but state resets on restart.
- **Key management:** the key comes from an env var. In production it would come from a KMS (envelope encryption) with rotation keyed on `keyId`.
- **No auth or rate limiting.** `userId` is taken on trust. In production the gateway would read it from a verified token and rate-limit per user.
