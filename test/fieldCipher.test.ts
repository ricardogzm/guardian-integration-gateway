import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { describe, test } from 'node:test';
import { FieldCipher } from '../src/fieldCipher.ts';

describe('FieldCipher', () => {
  const cipher = new FieldCipher(randomBytes(32));

  test('round-trips text, including non-ASCII', () => {
    const text = 'SSN 123-45-6789, café ☕';
    const enc = cipher.encrypt(text, 'rec-1');
    assert.equal(cipher.decrypt(enc, 'rec-1'), text);
    assert.ok(!enc.ciphertext.includes('123'));
  });

  test('uses a fresh IV each time', () => {
    const a = cipher.encrypt('same', 'r');
    const b = cipher.encrypt('same', 'r');
    assert.notEqual(a.iv, b.iv);
    assert.notEqual(a.ciphertext, b.ciphertext);
  });

  test('detects a tampered ciphertext', () => {
    const enc = cipher.encrypt('secret', 'r');
    const bytes = Buffer.from(enc.ciphertext, 'base64');
    bytes[0] = (bytes[0] ?? 0) ^ 0xff;
    assert.throws(() => cipher.decrypt({ ...enc, ciphertext: bytes.toString('base64') }, 'r'));
  });

  test('a ciphertext moved to another record fails to decrypt (AAD)', () => {
    const enc = cipher.encrypt('secret', 'record-A');
    assert.throws(() => cipher.decrypt(enc, 'record-B'));
  });

  test('a different key cannot decrypt', () => {
    const enc = cipher.encrypt('secret', 'r');
    assert.throws(() => new FieldCipher(randomBytes(32)).decrypt(enc, 'r'), /different key/);
  });

  test('rejects keys that are not 32 bytes', () => {
    assert.throws(() => new FieldCipher(randomBytes(16)), /32 bytes/);
    assert.throws(() => FieldCipher.fromBase64('c2hvcnQ='), /32 bytes/);
  });
});
