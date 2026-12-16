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
    return new FieldCipher(Buffer.from(encoded.trim(), 'base64'));
  }

  encrypt(plaintext: string, associatedData: string): EncryptedField {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.#key, iv);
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
    const decipher = createDecipheriv('aes-256-gcm', this.#key, Buffer.from(field.iv, 'base64'));
    decipher.setAAD(Buffer.from(associatedData, 'utf8'));
    decipher.setAuthTag(Buffer.from(field.tag, 'base64'));
    return Buffer.concat([
      decipher.update(Buffer.from(field.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
  }
}
