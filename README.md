# Guardian Integration Gateway

A middleware service between users and an external AI provider. It strips PII (personally identifiable information) before calling the AI, writes an encrypted audit log, and opens a circuit breaker after repeated AI failures.

**Stack:** Node.js 24, Express 5, TypeScript (run natively by Node, no build step), Zod, Docker + Compose.

**Demo:** [37-second video](demo/demo.mp4) of `./scripts/demo.sh` running against the service (no sound).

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
| AI failed or timed out | 502 | `upstream_error` | `Service Busy` | ~2 s (~5 s on timeout) |
| Circuit open | 503 + `Retry-After` | `circuit_open` | `Service Busy` | ~1 ms |
| Bad input | 400 (415 if not JSON) | | | ~1 ms |

Other routes: `GET /health` (circuit state, failure count, retry timer) and `POST /__mock/ai-mode` (`{"mode": "success" | "failure" | "random" | "hang"}`, active only when `ENABLE_MOCK_CONTROLS=true`).

## How it works

```
request ─▶ validate ─▶ 1. sanitize ─▶ 2. circuit breaker ─▶ mock AI (2 s)
                            │                  │
                            ▼                  ▼
                      3. audit log  ◀── outcome (success / upstream_error / circuit_open)
                 (original: AES-256-GCM, redacted: plaintext)
```

[src/app.ts](src/app.ts) validates requests with Zod, and [src/inquiryService.ts](src/inquiryService.ts) runs steps 1-3 in order.

### 1. Sanitizer ([src/sanitizer.ts](src/sanitizer.ts))

Replaces emails, credit cards, and SSNs (or 9 numeric digits) with `<REDACTED: EMAIL>`, `<REDACTED: CREDIT_CARD>`, and `<REDACTED: SSN>`. It fails closed: when in doubt, it redacts. Before matching, it converts digits from other scripts to ASCII and strips invisible characters. It judges each number as a whole run (13+ digits is a card, exactly 9 is an SSN), and redacts an email and a number together when they touch. Only the redacted text reaches the AI.

### 2. Mock AI call ([src/mockAiClient.ts](src/mockAiClient.ts))

Uses a 2-second `setTimeout` and returns `"Generated Answer"` or simulates a failure based on `MOCK_AI_MODE`. Each call also has a timeout (`AI_TIMEOUT_MS`, default 5 s). A hung provider cannot block the gateway, and a timeout counts as a failure.

### 3. Audit log ([src/fieldCipher.ts](src/fieldCipher.ts), [src/auditLog.ts](src/auditLog.ts))

Appends each handled inquiry to `data/audit-log.json` with the redacted text in plaintext and the original encrypted using AES-256-GCM. Every other field is bound as AAD (data bound to the encryption, so edits break decryption). Appends queue one by one, write and `fsync` a temp file, and rename it atomically; write failures return 500 so no answer goes out unaudited. Verify with `docker compose exec gateway node scripts/decrypt-audit.ts`.

### 4. Circuit breaker ([src/circuitBreaker.ts](src/circuitBreaker.ts))

One service-wide breaker (`CLOSED`, `OPEN`, `HALF_OPEN`) guards the shared AI call. After 3 consecutive AI failures, it opens and returns `"Service Busy"` (503 + `Retry-After`) in ~1 ms without calling the AI. After `CIRCUIT_RESET_TIMEOUT_MS` on a monotonic clock, one trial call checks recovery. Only AI failures count; internal bugs return 500, and late results from older states are ignored.

## Security review

Gemini and Claude Opus reviewed the service across three rounds (commits `5b33564`, `37d8202`, and `617712a`). Each round reproduced every finding first, then added regression tests that fail on the previous commit. The suite now holds 179 tests, including 23 from the final round that fail on `37d8202`. See [SECURITY.md](SECURITY.md) for details.

## Configuration

| Variable | Default | Notes |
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

- **Pattern redaction ceiling:** misses spelled-out PII ("john at example dot com", "four one one one...") and digits split by letters. Next step: add an NER/ML detector (such as Microsoft Presidio) behind `sanitize()`, keeping regexes as a fast first pass.
- **JSON file storage:** rewrites the whole array per append with a single-process queue. In production: use Postgres or a WORM (write-once) log with hash-chained records to detect deleted entries.
- **Prompt growth:** a placeholder can be longer than the text it replaces, so the redacted prompt can exceed `MAX_MESSAGE_LENGTH`. The cap limits the input only.
- **In-memory breaker:** each replica tracks its own state and resets on restart.
- **Key management:** the key comes from an env var; production should use a KMS (key management service) with envelope encryption and `keyId` rotation.
- **Auth and rate limiting:** `userId` is trusted from the body; production should read it from a verified token and rate-limit per user.
