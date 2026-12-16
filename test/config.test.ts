import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, test } from 'node:test';
import { loadConfig } from '../src/config.ts';

const key = randomBytes(32).toString('base64');

describe('loadConfig', () => {
  test('empty variables fall back to defaults instead of becoming 0', () => {
    const c = loadConfig({ AUDIT_ENCRYPTION_KEY: key, PORT: '', CIRCUIT_RESET_TIMEOUT_MS: '', MOCK_AI_DELAY_MS: '' });
    assert.equal(c.PORT, 3000);
    assert.equal(c.CIRCUIT_RESET_TIMEOUT_MS, 30_000);
    assert.equal(c.MOCK_AI_DELAY_MS, 2000);
  });

  test('whitespace-only variables also fall back to defaults', () => {
    const c = loadConfig({ AUDIT_ENCRYPTION_KEY: key, PORT: ' ', CIRCUIT_RESET_TIMEOUT_MS: '   ' });
    assert.equal(c.PORT, 3000);
    assert.equal(c.CIRCUIT_RESET_TIMEOUT_MS, 30_000);
  });

  test('rejects timer values that would overflow setTimeout', () => {
    for (const name of ['AI_TIMEOUT_MS', 'MOCK_AI_DELAY_MS', 'CIRCUIT_RESET_TIMEOUT_MS']) {
      assert.throws(() => loadConfig({ AUDIT_ENCRYPTION_KEY: key, [name]: '3000000000' }), new RegExp(name));
    }
  });

  test('requires the encryption key', () => {
    assert.throws(() => loadConfig({}), /AUDIT_ENCRYPTION_KEY is required/);
    assert.throws(() => loadConfig({ AUDIT_ENCRYPTION_KEY: '' }), /AUDIT_ENCRYPTION_KEY is required/);
  });

  test('rejects a malformed key without echoing it', () => {
    const bad = `${'A'.repeat(43)}=extra-ignored-chars`;
    assert.throws(
      () => loadConfig({ AUDIT_ENCRYPTION_KEY: bad }),
      (err: Error) => /canonical base64/.test(err.message) && !err.message.includes(bad),
    );
  });

  test('mock controls are off by default', () => {
    assert.equal(loadConfig({ AUDIT_ENCRYPTION_KEY: key }).ENABLE_MOCK_CONTROLS, false);
  });
});
