# Security Details

This document explains the security rules, edge cases, and hardening behind Guardian Integration Gateway. For setup and API usage, see [README.md](README.md).

## Sanitizer ([src/sanitizer.ts](src/sanitizer.ts))

The sanitizer replaces emails, credit cards, and SSNs with `<REDACTED: EMAIL>`, `<REDACTED: CREDIT_CARD>`, and `<REDACTED: SSN>`. It fails closed: a false positive costs a little context, while a false negative leaks PII (personally identifiable information) to an external provider.

### Normalization

Before matching, `normalizeForMatching()` runs six steps. The AI receives this normalized, redacted text.

1. **NFKC (Unicode normalization that folds look-alike characters):** converts full-width digits (`１２３`), non-breaking spaces, and mathematical digits to standard ASCII.
2. **Strip invisible characters:** removes format characters (zero-width spaces, soft hyphens, BOM, bidi marks), default-ignorables (variation selectors, combining grapheme joiner, Hangul fillers), and control characters other than tabs and newlines.
3. **Fold other scripts' digits:** maps decimal digits from every Unicode script—including Arabic-Indic (`١٢٣`), Persian (`۱۲۳`), Devanagari (`१२३`), and Bengali—to ASCII `0-9`.
4. **Fold digit look-alikes:** maps circled and dingbat digits (`❹`, `➊`, `⓵`, `⓫`, `⓿`), ideographic zero (`〇`), and Hangzhou numerals (`〡`–`〩`) that NFKC leaves alone.
5. **Strip combining marks on numbers and separators:** removes combining marks after digits, whitespace, punctuation, and symbols. This catches keycap digit sequences and underline/strikethrough text generators that mark every character, spaces included. Marks on letters stay (`josé`, `राम`).
6. **Fold ideographic dots:** turns ideographic full stops (`。`, `．`, `｡`) into `.`.

**Side effect:** multi-code-point emoji built with zero-width joiners or variation selectors reach the AI as separate characters.

### Number matching rules

The sanitizer judges numbers as whole runs and never cuts them mid-way. A run is digits joined by any amount of whitespace (including line breaks and indentation), punctuation, symbols, private-use characters, or unassigned code points. That covers `-`, `–`, `_`, `:`, `·`, `•`, `/`, spaced dashes (`4111 -- 1111`), blank lines, indented wraps, and quoted replies (`> `).

- **13 or more digits:** redacts the whole run as `CREDIT_CARD`, even if it fails Luhn (the card checksum) or has an unusual layout. Adjacent numbers (a card next to an SSN, or a date next to a card) redact together so nothing leaks.
- **Exactly 9 digits (any grouping):** redacts as `SSN` (matches the "9 numeric digits" rule).
- **Other lengths (10–12 digits, or shorter):** still checks inside the run for a `3-2-4` grouped SSN or 9 contiguous digits (for example, `room 1 123-45-6789` redacts only the SSN).

### Email matching and overlap handling

- **RFC 5322 and Unicode emails:** matches all unquoted RFC 5322 local-part characters (`john!doe@`, `o'connor@`), quoted local parts with backslash escapes (`"john \"jd\" doe"@`, up to 256 characters/escapes), Unicode letters and marks (`josé@`, `राम@`, `user@münchen.de`), any number of domain labels, and punycode TLDs (`xn--...`, ASCII encodings for international domains) in any case.
- **Merged overlaps:** emails and number runs match on the same text, then merge before redaction. When they touch (`4111 1111 1111 1111.john@example.com`), the union redacts so an email cannot take a card's last group and expose earlier digits.
- **Digits inside an email:** a number wholly inside an email (`123456789@example.com`) counts as part of the email, not as a separate SSN.
- **Redacted text only:** [test/api.test.ts](test/api.test.ts) verifies that only redacted text reaches the AI.

### ReDoS protection

ReDoS (slow regex backtracking on hostile input) is avoided by bounding quoted local parts, anchoring repetitions with lookbehinds, and keeping digits out of number separators so each run matches one way in linear time. [test/sanitizer.test.ts](test/sanitizer.test.ts) runs 23 hostile strings of up to ~50,000 characters (plus an input that expands to 72,000 characters under NFKC) and checks that each finishes in under 250 ms.

### Known false positives

Failing closed causes a few expected false positives:

- Lists of small numbers adding up to 13+ digits (`10 20 30 40 50 60 70`).
- Nine-digit amounts (`1,234,567.89`).
- Long numeric IDs (9 or 13+ digits).

Ordinary 10-digit phone numbers, dates, times, version numbers (`1.2.3.4`), and IPv4 addresses pass through untouched.

## Audit log crypto and write safety ([src/fieldCipher.ts](src/fieldCipher.ts), [src/auditLog.ts](src/auditLog.ts))

Each audited request appends one JSON record to `data/audit-log.json`:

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

### Encryption

- **AES-256-GCM with fresh IVs:** every record uses a new random 12-byte IV (a random value used once per record).
- **Full 16-byte auth tag:** Node.js GCM accepts tags cut down to 4 bytes by default, which makes forgery feasible. Decryption rejects any IV not equal to 12 bytes or any auth tag not equal to 16 bytes.
- **AAD (data bound to the encryption, so edits are detected):** every other record field—`id`, `timestamp`, `userId`, `redactedMessage`, `redactions` counts, `aiOutcome`, and `latencyMs`—is encoded as a fixed-order JSON array and bound as AAD. Editing any field or moving a ciphertext to another record makes decryption fail. (Deleting a whole record is not detected; see known limits in [README.md](README.md).)
- **Strict base64 decoding:** `iv`, `tag`, `ciphertext`, and `AUDIT_ENCRYPTION_KEY` must be canonical base64 (re-encoding must match the input). Junk or trailing characters throw an error instead of being skipped by `Buffer.from`.
- **Key validation and `keyId`:** startup fails unless `AUDIT_ENCRYPTION_KEY` decodes to exactly 32 bytes, and errors never echo the key. `keyId` stores the first 16 hex characters of the key's SHA-256 hash to support future key rotation.
- **Valid Unicode messages:** lone UTF-16 surrogates would silently turn into `U+FFFD` during UTF-8 encryption, altering stored audit data, so validation rejects them.
- **Decryption check:** `docker compose exec gateway node scripts/decrypt-audit.ts` ([scripts/decrypt-audit.ts](scripts/decrypt-audit.ts)) decrypts every record, checks AAD, reports all failures, and exits non-zero if any record fails.

### Write safety and durability

- **Serialized queue:** appends run through an in-process promise queue so concurrent requests cannot lose records ([test/auditLog.test.ts](test/auditLog.test.ts) tests 100 concurrent appends). A failed write does not jam later appends.
- **Atomic file writes:** each append opens a unique temp file (`<path>.<uuid>.tmp`) with exclusive create (`wx`) and mode `0600`, writes the JSON array, calls `fsync` (flushes data to disk), closes it, and renames it over the log file. Parent directories are created with mode `0700`.
- **Directory `fsync` and memory sync:** the in-memory record array updates right after the rename succeeds, before calling `fsync` on the directory. If directory `fsync` fails, the append rejects, but the next append cannot overwrite the file with stale memory and drop the record. Unsupported-platform codes (`EINVAL`, `EISDIR`, `EPERM`, `ENOTSUP`, `EOPNOTSUPP`) are tolerated.
- **Cleanup and corruption guard:** on error before rename, only a temp file created by that write is removed. Appends refuse to overwrite a corrupt or non-array audit file.
- **Fail-closed auditing:** if the audit write fails, `POST /secure-inquiry` returns 500; an AI answer never goes out without an audit record. Handled inquiries—including AI failures and circuit-open fallbacks—are audited unless an unexpected 500 aborts before the audit write. Rejected inputs (400/415) are not audited.

## Circuit breaker ([src/circuitBreaker.ts](src/circuitBreaker.ts))

```
CLOSED ──3 failures in a row──▶ OPEN ──CIRCUIT_RESET_TIMEOUT_MS──▶ HALF_OPEN
  ▲                                ▲                                    │
  └──────────trial succeeds────────┼────────────────────────────────────┤
                                   └──────────trial fails───────────────┘
```

- **Service-wide scope:** one breaker protects the shared AI dependency for all users.
- **Consecutive failures only:** in `CLOSED`, any success resets the failure count.
- **Fast fallback in `OPEN`:** calls return `"Service Busy"` (503 + `Retry-After` in whole seconds, minimum 1 s) in ~1 ms without calling the AI.
- **Single trial in `HALF_OPEN`:** after `CIRCUIT_RESET_TIMEOUT_MS` (30 s default, 15 s in Compose), the breaker enters `HALF_OPEN` lazily and lets one trial call through while rejecting concurrent callers with 503.
- **Epoch tagging:** every transition increments an epoch counter. Late results from a call admitted in an earlier epoch are ignored, so a slow call cannot close a tripped breaker early or count against it after recovery.
- **Error isolation (`isFailure`):** only `AiServiceError` (upstream failure or timeout) counts toward tripping and returns 502 `"Service Busy"`. Internal bugs return 500, do not count, and do not consume the `HALF_OPEN` trial. If `isFailure` throws, the `HALF_OPEN` trial slot still releases so the breaker cannot wedge.
- **Monotonic clock and timeouts:** cool-down uses `performance.now()` (unaffected by NTP system clock jumps) with `retryAfterMs` rounded up to whole milliseconds. Every AI call uses `AbortSignal.timeout(AI_TIMEOUT_MS)` (default 5 s) so a hung provider cannot stall the gateway or prevent tripping.

## Input validation and configuration ([src/app.ts](src/app.ts), [src/config.ts](src/config.ts))

- **Strict JSON input:** `POST /secure-inquiry` requires `Content-Type: application/json` (415 otherwise) and caps bodies at 32 KB (`express.json({ limit: '32kb', strict: true })`). Zod `strictObject` rejects unknown fields and array bodies, returning one error per problem.
- **Opaque `userId`:** stored and logged in plaintext, so it must be 1–128 characters from `[A-Za-z0-9_.:-]` (blocks log injection and emails) and must pass `sanitize(userId)` unchanged (blocks SSNs and cards like `123_45_6789` or `4111:1111:1111:1111`).
- **Post-normalization message checks:** `message` must be well-formed Unicode, non-empty, and within `MAX_MESSAGE_LENGTH` (default 4000) both before and after `normalizeForMatching()`. This blocks NFKC expansion bypasses (`U+FDFA` expands 18x) and rejects blank or invisible-only messages.
- **HTTP headers:** enables `helmet`, disables `x-powered-by`, sets `trust proxy` to `false`, and sets `Cache-Control: no-store` on `POST /secure-inquiry` responses handled by the route.
- **Config parsing:** blank or whitespace-only env vars (`PORT=`, `CIRCUIT_RESET_TIMEOUT_MS=" "`) fall back to defaults instead of coercing to `0`. Timer settings (`AI_TIMEOUT_MS`, `MOCK_AI_DELAY_MS`, `CIRCUIT_RESET_TIMEOUT_MS`) are capped at `2^31 - 1` ms (~24.8 days) so Node timers cannot overflow.

## Logging and error handling ([src/logger.ts](src/logger.ts), [src/app.ts](src/app.ts))

- **No message text in logs:** JSON log lines write to stdout (`info`) and stderr (`warn`, `error`) with IDs, redaction counts, outcomes, latency, and circuit state only—never original or redacted message text (verified in [test/api.test.ts](test/api.test.ts)).
- **Controlled error output:** 500 errors log the error cause chain (up to 5 links via `describeError`) and return `{ "error": "internal_error" }`. Validation errors report the field path and failed rule without echoing input. The error handler respects `res.headersSent`.

## Container and deployment hardening ([Dockerfile](Dockerfile), [compose.yaml](compose.yaml))

- **Pinned minimal build:** the multi-stage `Dockerfile` pins `node:24-alpine` by SHA-256 digest and installs production dependencies only with `npm ci --omit=dev --ignore-scripts`.
- **Non-root runtime:** runs as the `node` user with `/app/data` owned by `node:node` (`chmod 700`) and audit files written `0600`.
- **Compose sandbox:** uses a read-only root filesystem, `tmpfs` at `/tmp` (`rw,noexec,nosuid,nodev,size=16m`), `mem_limit: 256m`, `pids_limit: 100`, `cap_drop: [ALL]`, and `no-new-privileges:true`.
- **Loopback-only binding:** Compose binds the port to `127.0.0.1` because it sets `ENABLE_MOCK_CONTROLS=true` for local demos, exposing the unauthenticated `POST /__mock/ai-mode` route. Outside Compose, `ENABLE_MOCK_CONTROLS` defaults to `false`.

## Security review history

Three review rounds with Gemini and Claude Opus hardened the service before completion:

- **Round 1 (`5b33564`):** invisible-char stripping, Unicode/punycode emails, post-NFKC length cap, 16-byte GCM tags, AAD binding, strict key decoding, unique atomic temp files, `AiServiceError` isolation, epoch-tagged breaker calls, `userId` PII checks, and container/loopback hardening.
- **Round 2 (`37d8202`):** sanitizer redesign (all-script digit folding, whole-run number matching, RFC 5322 + quoted email local parts, linear-time regexes), full-record AAD including counts and latency, file + directory `fsync`, strict base64 for all cipher fields, lone-surrogate rejection, monotonic clock, and `Cache-Control: no-store` (155 tests).
- **Round 3 (`617712a`):** joint email/number span merging, combining marks stripped after separators, unbounded separators (including private-use/unassigned), circled/dingbat/Hangzhou digit folding, escaped quoted locals up to 256 chars, in-memory audit sync before directory `fsync`, temp-file ownership check, and releasing the `HALF_OPEN` trial if `isFailure` throws (179 tests; 23 fail on `37d8202`).
