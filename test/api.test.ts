import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, beforeEach, describe, test } from 'node:test';
import { createApp } from '../src/app.ts';
import { auditAad, JsonFileAuditLog, type AuditRecord } from '../src/auditLog.ts';
import { CircuitBreaker } from '../src/circuitBreaker.ts';
import { FieldCipher } from '../src/fieldCipher.ts';
import { InquiryService } from '../src/inquiryService.ts';
import type { Logger, LogFields } from '../src/logger.ts';
import { AiServiceError, MockAiClient } from '../src/mockAiClient.ts';

const AI_DELAY_MS = 300;
const dir = await mkdtemp(join(tmpdir(), 'api-test-'));

let baseUrl = '';
let auditPath = '';
let ai: MockAiClient;
let cipher: FieldCipher;
let closeServer: () => Promise<void> = async () => {};
let logs: { level: string; event: string; fields: LogFields }[] = [];

const captureLogger: Logger = {
  info: (event, fields = {}) => logs.push({ level: 'info', event, fields }),
  warn: (event, fields = {}) => logs.push({ level: 'warn', event, fields }),
  error: (event, fields = {}) => logs.push({ level: 'error', event, fields }),
};

async function start(opts: { aiTimeoutMs?: number } = {}) {
  await closeServer();
  auditPath = join(dir, `${crypto.randomUUID()}.json`);
  ai = new MockAiClient({ mode: 'success', delayMs: AI_DELAY_MS, failureRate: 0 });
  cipher = new FieldCipher(randomBytes(32));
  logs = [];
  const breaker = new CircuitBreaker({
    failureThreshold: 3,
    resetTimeoutMs: 60_000,
    isFailure: (error) => error instanceof AiServiceError, // as in server.ts
  });
  const logger = captureLogger;
  const service = new InquiryService({
    ai,
    breaker,
    cipher,
    auditLog: new JsonFileAuditLog(auditPath),
    logger,
    aiTimeoutMs: opts.aiTimeoutMs ?? 5000,
  });
  const app = createApp({ service, breaker, logger, maxMessageLength: 100, mockControls: ai });
  const server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  closeServer = () => new Promise((r) => server.close(() => r()));
}

async function inquire(body: unknown) {
  const started = performance.now();
  const res = await fetch(`${baseUrl}/secure-inquiry`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  return { res, body: await res.json(), ms: performance.now() - started };
}

const readAudit = async (): Promise<AuditRecord[]> => JSON.parse(await readFile(auditPath, 'utf8'));

beforeEach(() => start());
after(async () => {
  await closeServer();
  await rm(dir, { recursive: true, force: true });
});

describe('POST /secure-inquiry', () => {
  test('redacts PII, answers after the AI delay, and audits the request', async () => {
    const message = 'Email me at jo@ex.com, SSN 123-45-6789, card 4111 1111 1111 1111';
    const { res, body, ms } = await inquire({ userId: 'user-42', message });

    assert.equal(res.status, 200);
    assert.equal(body.answer, 'Generated Answer');
    assert.equal(body.outcome, 'success');
    assert.equal(
      body.redactedMessage,
      'Email me at <REDACTED: EMAIL>, SSN <REDACTED: SSN>, card <REDACTED: CREDIT_CARD>',
    );
    assert.equal(res.headers.get('x-request-id'), body.requestId);
    assert.ok(ms >= AI_DELAY_MS - 20, `answered in ${ms}ms, expected the AI delay`);

    const [record] = await readAudit();
    assert.ok(record);
    assert.equal(record.id, body.requestId);
    assert.equal(record.userId, 'user-42');
    assert.equal(record.redactedMessage, body.redactedMessage);
    assert.equal(record.aiOutcome, 'success');
    // The original is encrypted at rest and decrypts back exactly.
    const raw = await readFile(auditPath, 'utf8');
    assert.ok(!raw.includes('jo@ex.com') && !raw.includes('123-45-6789') && !raw.includes('4111'));
    assert.equal(cipher.decrypt(record.originalMessage, auditAad(record)), message);
  });

  test('editing an audit record breaks decryption (fields are bound as AAD)', async () => {
    await inquire({ userId: 'user-42', message: 'hello' });
    const [record] = await readAudit();
    assert.ok(record);
    for (const tampered of [
      { ...record, userId: 'someone-else' },
      { ...record, redactedMessage: 'edited' },
      { ...record, aiOutcome: 'circuit_open' as const },
      { ...record, timestamp: new Date(1).toISOString() },
      { ...record, redactions: { EMAIL: 0, CREDIT_CARD: 0, SSN: 1 } },
      { ...record, latencyMs: record.latencyMs + 1 },
    ]) {
      assert.throws(() => cipher.decrypt(tampered.originalMessage, auditAad(tampered)));
    }
  });

  test('a bug in our own code is a 500, logged with its cause, and never trips the breaker', async () => {
    ai.generate = () =>
      Promise.reject(new TypeError('wrapper bug', { cause: new Error('root cause details') }));
    for (let i = 0; i < 4; i++) {
      const { res, body } = await inquire({ userId: 'u', message: 'hi' });
      assert.equal(res.status, 500, `request ${i + 1}`);
      assert.deepEqual(body, { error: 'internal_error' });
    }
    const health = await (await fetch(`${baseUrl}/health`)).json();
    assert.deepEqual(health.circuit, { state: 'CLOSED', consecutiveFailures: 0, retryAfterMs: 0 });

    const errors = logs.filter((l) => l.event === 'unhandled_error');
    assert.equal(errors.length, 4);
    assert.equal(errors[0]?.fields.error, 'TypeError: wrapper bug <- Error: root cause details');
    await assert.rejects(readFile(auditPath), { code: 'ENOENT' });
  });

  test('responses are marked uncacheable', async () => {
    const { res } = await inquire({ userId: 'u', message: 'hi' });
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });

  test('logs never contain the message text', async () => {
    ai.mode = 'failure';
    await inquire({ userId: 'u', message: 'secret jane@example.com 123-45-6789 plain-words' });
    const dump = JSON.stringify(logs);
    for (const needle of ['jane', '123-45', 'plain-words', 'REDACTED']) {
      assert.ok(!dump.includes(needle), `log contains ${needle}`);
    }
  });

  test('sends only the redacted text to the AI', async () => {
    const seen: string[] = [];
    const original = ai.generate.bind(ai);
    ai.generate = (prompt, signal) => {
      seen.push(prompt);
      return original(prompt, signal);
    };
    await inquire({ userId: 'u', message: 'my ssn is 123456789' });
    assert.deepEqual(seen, ['my ssn is <REDACTED: SSN>']);
  });

  test('an AI failure returns the "Service Busy" fallback (502) and is audited', async () => {
    ai.mode = 'failure';
    const { res, body } = await inquire({ userId: 'u', message: 'hello' });
    assert.equal(res.status, 502);
    assert.equal(body.answer, 'Service Busy');
    assert.equal(body.outcome, 'upstream_error');
    assert.equal((await readAudit())[0]?.aiOutcome, 'upstream_error');
  });

  test('after 3 failures in a row the circuit opens and answers instantly', async () => {
    ai.mode = 'failure';
    for (let i = 0; i < 3; i++) {
      const { res, ms } = await inquire({ userId: 'u', message: `try ${i}` });
      assert.equal(res.status, 502);
      assert.ok(ms >= AI_DELAY_MS - 20, 'failures still wait for the AI');
    }

    // The AI would now succeed, but the breaker does not even ask it.
    ai.mode = 'success';
    const { res, body, ms } = await inquire({ userId: 'u', message: 'try 4' });
    assert.equal(res.status, 503);
    assert.equal(body.answer, 'Service Busy');
    assert.equal(body.outcome, 'circuit_open');
    assert.equal(res.headers.get('retry-after'), '60');
    assert.ok(ms < 100, `circuit-open response took ${ms.toFixed(0)}ms`);

    const health = await (await fetch(`${baseUrl}/health`)).json();
    assert.equal(health.circuit.state, 'OPEN');

    const outcomes = (await readAudit()).map((r) => r.aiOutcome);
    assert.deepEqual(outcomes, ['upstream_error', 'upstream_error', 'upstream_error', 'circuit_open']);
  });

  test('an AI call that hangs is cut off by the timeout and counts as a failure', async () => {
    await start({ aiTimeoutMs: 100 });
    ai.mode = 'hang';
    const { res, ms } = await inquire({ userId: 'u', message: 'hi' });
    assert.equal(res.status, 502);
    assert.ok(ms < 1000);
    const health = await (await fetch(`${baseUrl}/health`)).json();
    assert.equal(health.circuit.consecutiveFailures, 1);
  });

  describe('input validation', () => {
    for (const [name, body] of [
      ['missing message', { userId: 'u' }],
      ['missing userId', { message: 'hi' }],
      ['empty message', { userId: 'u', message: '' }],
      ['non-string message', { userId: 'u', message: 42 }],
      ['userId with newline', { userId: 'u\nfake-log-line', message: 'hi' }],
      ['userId that is an email', { userId: 'jane@example.com', message: 'hi' }],
      ['userId that is an SSN', { userId: '123-45-6789', message: 'hi' }],
      ['message that expands past the limit under NFKC', { userId: 'u', message: '\uFDFA'.repeat(10) }],
      ['message of only invisible characters', { userId: 'u', message: '\u200B\u200B\uFE0F' }],
      ['message with a lone surrogate', { userId: 'u', message: 'hi \uD800 there' }],
      ['userId that is a card with _ separators', { userId: '4111_1111_1111_1111', message: 'hi' }],
      ['userId that is a card with : separators', { userId: '4111:1111:1111:1111', message: 'hi' }],
      ['userId that is an SSN with _ separators', { userId: '123_45_6789', message: 'hi' }],
      ['userId that is a card with 4+ separators', { userId: '4111----1111----1111----1111', message: 'hi' }],
      ['message over the limit', { userId: 'u', message: 'x'.repeat(101) }],
      ['unknown field', { userId: 'u', message: 'hi', admin: true }],
      ['array body', [{ userId: 'u', message: 'hi' }]],
    ] as const) {
      test(`rejects ${name} with 400`, async () => {
        const { res, body: resBody } = await inquire(body);
        assert.equal(res.status, 400);
        assert.equal(resBody.error, 'invalid_request');
      });
    }

    test('each problem gets exactly one error', async () => {
      const cases = [
        [{ userId: 'u', message: '' }, 'message must not be empty'],
        [{ userId: 'u', message: 'x'.repeat(101) }, 'message must be at most 100 characters'],
        [{ userId: 'jane@example.com', message: 'hi' }, 'userId must be 1-128 characters: letters, digits, _ . : -'],
        [{ userId: '123_45_6789', message: 'hi' }, 'userId must not contain PII'],
      ] as const;
      for (const [input, message] of cases) {
        const { body } = await inquire(input);
        assert.equal(body.details.length, 1, JSON.stringify(body.details));
        assert.equal(body.details[0].message, message);
      }
    });

    test('rejects malformed JSON with 400', async () => {
      const { res } = await inquire('{"userId": "u", "message": ');
      assert.equal(res.status, 400);
    });

    for (const contentType of ['text/plain', 'application/x-www-form-urlencoded', undefined]) {
      test(`rejects content type ${contentType ?? '(none)'} with 415`, async () => {
        const res = await fetch(`${baseUrl}/secure-inquiry`, {
          method: 'POST',
          headers: contentType ? { 'content-type': contentType } : {},
          body: contentType ? 'userId=u&message=hi' : null,
        });
        assert.equal(res.status, 415);
        assert.equal((await res.json()).error, 'unsupported_media_type');
      });
    }

    test('nothing is audited for a rejected request', async () => {
      await inquire({ userId: 'u' });
      await assert.rejects(readFile(auditPath), { code: 'ENOENT' });
    });
  });
});

describe('POST /__mock/ai-mode', () => {
  test('switches the mock AI mode', async () => {
    const res = await fetch(`${baseUrl}/__mock/ai-mode`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ mode: 'failure' }),
    });
    assert.equal(res.status, 200);
    assert.equal(ai.mode, 'failure');
  });
});
