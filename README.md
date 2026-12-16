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

Run the tests: `npm test` (179 tests). Typecheck: `npm run typecheck`.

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
| Bad input | 400 (415 if not JSON) | | | ~1 ms |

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

- **Fails closed.** A false positive costs a little context. A false negative sends PII to a third party. When in doubt, redact.
- **Normalize first.** Before matching:
  - NFKC folds full-width `１２３`, non-breaking spaces and math digits.
  - Every script's digits become ASCII, so Arabic-Indic `١٢٣`, Persian `۱۲۳`, Devanagari `१२३` and others are caught. These are what Arabic, Persian and Hindi keyboards type by default.
  - Invisible characters are stripped: zero-width spaces, soft hyphens, variation selectors, Hangul fillers, control characters.
  - Circled and dingbat digits that NFKC leaves alone (`❹`, `➊`, Hangzhou `〡`) become ASCII digits.
  - Combining marks on digits and separators are dropped: keycaps `4️⃣`, and "underline text" generators that mark every character, spaces included. Marks on letters stay (`josé`).
  - Ideographic full stops `。` become `.`.
- **Numbers are judged as whole runs, never cut.** A run is digits joined by any amount of whitespace (line breaks and indentation included), punctuation, symbols or private-use characters. That covers `-`, `–`, `_`, `:`, `·`, `•`, `/`, spaced dashes like `4111 -- 1111`, and a card wrapped onto an indented or quoted (`> `) line. Then:
  - **13 or more digits:** the whole run is redacted as `CREDIT_CARD`, Luhn-valid or not, whatever the layout. This is also true when it is really two numbers side by side (a card next to an SSN, a date next to a card). An earlier version cut runs at 19 digits and left the rest of the next number visible.
  - **Exactly 9 digits, however grouped:** `SSN` (the spec's "9 numeric digits").
  - **Otherwise:** an SSN inside the run is still found (`room 1 123-45-6789`).
- **Emails:** every character RFC 5322 allows (`john!doe@`, `o'connor@`), quoted local parts with escapes (`"john \"jd\" doe"@`), Unicode letters and marks (`josé@`, `राम@`, `user@münchen.de`), any number of domain labels, punycode TLDs in any case.
- **Emails and numbers are found on the same text, then redacted together.** Where they touch (`4111 1111 1111 1111.john@example.com`), the union is redacted, so an email can never take the last group of a card and leave the rest visible. A number wholly inside an email (`123456789@example.com`) counts as part of the email.
- **Known false positives** (the price of failing closed): lists of small numbers that add up to 13+ digits (`10 20 30 40 50 60 70`), 9-digit amounts (`1,234,567.89`), and long ids. Phone numbers, dates, times, versions and IPs pass through.
- **Side effect:** emoji built with zero-width joiners or variation selectors (👨‍👩‍👧) reach the AI as their separate parts.
- **No ReDoS:** repetitions are bounded or pinned with a lookbehind, and a separator never contains a digit, so each run matches exactly one way. A test feeds two dozen hostile strings of up to 50,000 characters and checks each runs in under 250 ms (actual: a few ms).
- **Validation sees what the AI will see:** the length cap applies after normalization (NFKC can turn one character into 18), and a message of only invisible characters is rejected.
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
- **Every other field of the record is bound in as associated data (AAD):** `id`, `timestamp`, `userId`, `redactedMessage`, the `redactions` counts, `aiOutcome` and `latencyMs`. Editing any of them in the file, or copying a ciphertext into another record, makes decryption fail. Tampering shows. (Deleting a whole record does not; see known limits.)
- **Strict decoding:** `iv`, `tag` and `ciphertext` must be canonical base64. Junk appended in the file is an error, not silently skipped.
- **Messages must be valid Unicode.** A lone UTF-16 surrogate would be silently replaced when encrypted, so the audit log would not hold what was sent. Such messages are rejected.
- **`keyId`** is a SHA-256 fingerprint of the key, ready for key rotation. The key itself is never stored; it comes from `AUDIT_ENCRYPTION_KEY`. The service refuses to start unless the key is exactly 32 bytes of canonical base64 (`Buffer.from` silently ignores junk characters, so that is checked explicitly).
- **Safe writes:** appends go through a promise queue (no lost records under concurrency; a test fires 100 at once). Each write goes to a uniquely named temp file, which is fsynced, renamed over the log, and then the directory is fsynced. Neither a process crash nor a power loss can leave half a file. A failed write removes its temp file. The in-memory copy is updated the moment the rename succeeds, so even if the final fsync fails, the next append cannot drop the record. A corrupt file is never overwritten.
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
- **Only AI failures count.** An AI error or timeout is a 502 fallback and counts toward tripping. A bug in our own code is a 500, logged with its error chain. It does not count toward tripping and does not use up the HALF_OPEN trial, so an internal bug can never show up as "Service Busy".
- **Monotonic clock.** The cool-down uses `performance.now()`, so a wall-clock (NTP) jump cannot stretch or skip it.
- **One breaker for the whole service**, not per user. It protects the shared upstream dependency.

## Other security measures

- Strict input validation with Zod: `Content-Type: application/json` required (415 otherwise), unknown fields rejected, message length capped (`MAX_MESSAGE_LENGTH`, default 4000), body capped at 32 KB. `userId` is stored and logged in plaintext, so it must be an opaque id: letters, digits and `_ . : -` only (blocks log injection and emails), and it is rejected if the sanitizer finds PII in it (`123_45_6789`, `4111:1111:1111:1111`).
- Responses carry `Cache-Control: no-store`.
- Logs never contain message text, original or redacted. Only ids, counts, outcomes and timings. Errors return generic bodies.
- `helmet` security headers, `x-powered-by` off.
- Container: base image pinned by digest, non-root `node` user, read-only root filesystem, `noexec` tmpfs, memory and process limits, all Linux capabilities dropped, `no-new-privileges`, audit volume `chmod 700` and the file `0600`.
- Compose publishes the port on `127.0.0.1` only. The demo's mock-control endpoint has no auth, so it must not be reachable from the network. It is off by default outside Compose.
- Empty or blank config values (`PORT=`) fall back to defaults instead of silently becoming `0`. Timer settings are capped at 2^31-1 ms, past which Node's timers misfire.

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

- **Pattern redaction has a ceiling.** It will not catch "john at example dot com", numbers spelled out in words ("four one one one..."), digits broken up by letters, or digit-like symbols outside Unicode's digit categories that the fold table does not list. Next step: add an NER/ML detector (for example Microsoft Presidio) behind the same `sanitize()` interface, and keep the regexes as a fast first pass.
- **The JSON file** rewrites the whole array on every append, and its write queue is per process. Fine for a mock. In production: an append-only store (Postgres, or a WORM log) with hash-chained records for tamper evidence.
- **Redaction can make the prompt longer** than `MAX_MESSAGE_LENGTH`, since a placeholder is longer than a short email. The cap bounds the input, not the prompt.
- **The circuit breaker is in memory**, so each replica has its own. Fine, and often what you want, but state resets on restart.
- **Key management:** the key comes from an env var. In production it would come from a KMS (envelope encryption) with rotation keyed on `keyId`.
- **No auth or rate limiting.** `userId` is taken on trust. In production the gateway would read it from a verified token and rate-limit per user.
