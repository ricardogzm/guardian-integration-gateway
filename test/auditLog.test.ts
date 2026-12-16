import assert from 'node:assert/strict';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises';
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

  test('a failed rename leaves no temp file behind', async () => {
    const sub = join(dir, 'failing');
    const path = join(sub, 'log.json');
    const log = new JsonFileAuditLog(path);
    await log.readAll(); // load (empty) now, so the append below skips reading the file
    // A non-empty directory where the log should be: the temp file is
    // written, then the rename over the directory fails.
    await mkdir(join(path, 'blocker'), { recursive: true });
    await assert.rejects(log.append(record('x')), { syscall: 'rename' });
    assert.deepEqual(await readdir(sub), ['log.json']);
  });

  test('a failure after the rename does not lose the record later', async () => {
    const sub = join(dir, 'fsync-fails');
    const path = join(sub, 'log.json');
    const log = new JsonFileAuditLog(path);
    await log.append(record('A'));
    // Write + search but no read permission: the temp file and rename work,
    // opening the directory to fsync it fails with EACCES.
    await chmod(sub, 0o300);
    try {
      await assert.rejects(log.append(record('B')), { code: 'EACCES' });
    } finally {
      await chmod(sub, 0o700);
    }
    await log.append(record('C'));
    const parsed: AuditRecord[] = JSON.parse(await readFile(path, 'utf8'));
    assert.deepEqual(parsed.map((r) => r.id), ['A', 'B', 'C']);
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
