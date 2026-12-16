import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

/**
 * Field-level encryption with AES-256-GCM (authenticated encryption).
 *
 * - A fresh random 96-bit IV per value. Never reused with the same key.
 * - The GCM auth tag detects any change to the ciphertext.
 * - Associated data (AAD) binds a ciphertext to its record id. Copying an
 *   encrypted message into another audit record makes decryption fail.
 * - `keyId` is a fingerprint of the key, so a future key rotation can tell
 *   which key encrypted which record. The key itself is never stored.
 */

export interface EncryptedField {
  alg: 'aes-256-gcm';
  keyId: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

/**
 * Strict base64 decode for the key. Buffer.from(s, 'base64') silently skips
 * junk characters and anything after padding, so a mangled key could still
 * come out as 32 bytes. Re-encoding must reproduce the input exactly.
 */
export function decodeKey(encoded: string): Buffer {
  const trimmed = encoded.trim();
  const key = Buffer.from(trimmed, 'base64');
  if (key.length !== KEY_BYTES || key.toString('base64') !== trimmed) {
    throw new Error(`Encryption key must be ${KEY_BYTES} bytes, base64-encoded (openssl rand -base64 32)`);
  }
  return key;
}

/** Base64 decode that rejects junk characters and trailing data instead of skipping them. */
function strictBase64(value: string, field: string): Buffer {
  const buf = Buffer.from(value, 'base64');
  if (buf.toString('base64') !== value) throw new Error(`${field} is not canonical base64`);
  return buf;
}

export class FieldCipher {
  readonly keyId: string;
  readonly #key: Buffer;

  constructor(key: Buffer) {
    if (key.length !== KEY_BYTES) {
      throw new Error(`Encryption key must be ${KEY_BYTES} bytes, got ${key.length}`);
    }
    this.#key = Buffer.from(key);
    this.keyId = createHash('sha256').update(key).digest('hex').slice(0, 16);
  }

  /** Accepts a base64 key, e.g. from `openssl rand -base64 32`. */
  static fromBase64(encoded: string): FieldCipher {
    return new FieldCipher(decodeKey(encoded));
  }

  encrypt(plaintext: string, associatedData: string): EncryptedField {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.#key, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(Buffer.from(associatedData, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return {
      alg: 'aes-256-gcm',
      keyId: this.keyId,
      iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'),
      ciphertext: ciphertext.toString('base64'),
    };
  }

  decrypt(field: EncryptedField, associatedData: string): string {
    if (field.alg !== 'aes-256-gcm') throw new Error(`Unsupported algorithm: ${field.alg}`);
    if (field.keyId !== this.keyId) throw new Error(`Encrypted with a different key (${field.keyId})`);
    const iv = strictBase64(field.iv, 'iv');
    const tag = strictBase64(field.tag, 'tag');
    const ciphertext = strictBase64(field.ciphertext, 'ciphertext');
    // Without these checks GCM accepts a tag cut down to 4 bytes, which makes forgery feasible.
    if (iv.length !== IV_BYTES) throw new Error(`IV must be ${IV_BYTES} bytes, got ${iv.length}`);
    if (tag.length !== TAG_BYTES) throw new Error(`Auth tag must be ${TAG_BYTES} bytes, got ${tag.length}`);
    const decipher = createDecipheriv('aes-256-gcm', this.#key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.from(associatedData, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([
      decipher.update(ciphertext),
      decipher.final(),
    ]).toString('utf8');
  }
}
