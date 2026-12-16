import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, describe, test } from 'node:test';
import { JsonFileAuditLog, type AuditRecord } from '../src/auditLog.ts';

const dir = await mkdtemp(join(tmpdir(), 'audit-test-'));
after(() => rm(dir, { recursive: true, force: true }));

function record(id: string): AuditRecord {
  return {
    id,
    timestamp: new Date(0).toISOString(),
    userId: 'u1',
    originalMessage: { alg: 'aes-256-gcm', keyId: 'k', iv: '', tag: '', ciphertext: '' },
    redactedMessage: 'hi',
    redactions: { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 },
    aiOutcome: 'success',
    latencyMs: 1,
  };
}

describe('JsonFileAuditLog', () => {
  test('creates the file and parent dirs, and writes a JSON array', async () => {
    const path = join(dir, 'nested', 'a.json');
    const log = new JsonFileAuditLog(path);
    await log.append(record('1'));
    const parsed = JSON.parse(await readFile(path, 'utf8'));
    assert.deepEqual(parsed.map((r: AuditRecord) => r.id), ['1']);
  });

  test('100 concurrent appends lose nothing', async () => {
    const path = join(dir, 'concurrent.json');
    const log = new JsonFileAuditLog(path);
    await Promise.all(Array.from({ length: 100 }, (_, i) => log.append(record(String(i)))));
    const parsed: AuditRecord[] = JSON.parse(await readFile(path, 'utf8'));
    assert.equal(parsed.length, 100);
    assert.equal(new Set(parsed.map((r) => r.id)).size, 100);
    assert.deepEqual((await readdir(dir)).filter((f) => f.endsWith('.tmp')), []);
  });

  test('keeps existing records across restarts', async () => {
    const path = join(dir, 'restart.json');
    await new JsonFileAuditLog(path).append(record('first'));
    await new JsonFileAuditLog(path).append(record('second'));
    const parsed: AuditRecord[] = JSON.parse(await readFile(path, 'utf8'));
    assert.deepEqual(parsed.map((r) => r.id), ['first', 'second']);
  });

  test('a failed write leaves no temp file behind', async () => {
    const sub = join(dir, 'failing');
    const path = join(sub, 'log.json');
    await mkdir(path, { recursive: true }); // a directory where the file should be: rename fails
    const log = new JsonFileAuditLog(path);
    await assert.rejects(log.append(record('x')));
    assert.deepEqual(await readdir(sub), ['log.json']);
  });

  test('refuses to overwrite a corrupt file', async () => {
    const path = join(dir, 'corrupt.json');
    await writeFile(path, '{"not": "an array"}');
    const log = new JsonFileAuditLog(path);
    await assert.rejects(log.append(record('x')), /refusing to overwrite/);
    assert.equal(await readFile(path, 'utf8'), '{"not": "an array"}');
    // A failed write does not jam the queue for later callers.
    await assert.rejects(log.append(record('y')), /refusing to overwrite/);
  });
});
