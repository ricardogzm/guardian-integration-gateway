import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { EncryptedField } from './fieldCipher.ts';
import type { PiiType } from './sanitizer.ts';

/** What happened to the AI call for this inquiry. */
export type AiOutcome = 'success' | 'upstream_error' | 'circuit_open';

export interface AuditRecord {
  id: string;
  timestamp: string;
  userId: string;
  /** The message as the user sent it. Encrypted; AAD is `auditAad(record)`. */
  originalMessage: EncryptedField;
  /** The message after PII redaction. This is what the AI saw. */
  redactedMessage: string;
  redactions: Record<PiiType, number>;
  aiOutcome: AiOutcome;
  latencyMs: number;
}

/**
 * Associated data for encrypting `originalMessage`. Binds the ciphertext to
 * the record's other fields, so editing userId, timestamp, the redacted text
 * or the outcome in the file makes decryption fail. Tampering shows.
 */
export function auditAad(record: Pick<AuditRecord, 'id' | 'timestamp' | 'userId' | 'redactedMessage' | 'aiOutcome'>): string {
  return JSON.stringify([record.id, record.timestamp, record.userId, record.redactedMessage, record.aiOutcome]);
}

/**
 * Mock database: one JSON file holding an array of audit records.
 *
 * - Writes are serialized through a promise queue, so concurrent requests
 *   cannot interleave a read-modify-write and lose records.
 * - Each write goes to a temp file that is then renamed over the real one.
 *   Rename is atomic, so a crash mid-write cannot leave half a JSON file.
 * - If the existing file is not valid JSON, appends fail loudly instead of
 *   overwriting it. Audit data is never thrown away silently.
 */
export class JsonFileAuditLog {
  readonly #path: string;
  #records: AuditRecord[] | undefined;
  #queue: Promise<unknown> = Promise.resolve();

  constructor(path: string) {
    this.#path = path;
  }

  append(record: AuditRecord): Promise<void> {
    const next = this.#queue.then(() => this.#write(record));
    // Keep the queue alive even if this write fails.
    this.#queue = next.catch(() => {});
    return next;
  }

  async readAll(): Promise<AuditRecord[]> {
    await this.#queue;
    return structuredClone(await this.#load());
  }

  async #write(record: AuditRecord): Promise<void> {
    const records = await this.#load();
    const updated = [...records, record];
    await mkdir(dirname(this.#path), { recursive: true, mode: 0o700 });
    // Unique per write, so two logs on the same file can never share a temp file.
    const tmp = `${this.#path}.${randomUUID()}.tmp`;
    try {
      await writeFile(tmp, `${JSON.stringify(updated, null, 2)}\n`, { mode: 0o600 });
      await rename(tmp, this.#path);
    } catch (error) {
      // Don't leave a stray copy of the whole audit log behind. The original error wins.
      await rm(tmp, { force: true }).catch(() => {});
      throw error;
    }
    // Only commit to memory once the file is safely on disk.
    this.#records = updated;
  }

  async #load(): Promise<AuditRecord[]> {
    if (this.#records) return this.#records;
    let raw: string;
    try {
      raw = await readFile(this.#path, 'utf8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return (this.#records = []);
      throw error;
    }
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      throw new Error(`Audit log at ${this.#path} is not a JSON array; refusing to overwrite it`);
    }
    return (this.#records = parsed as AuditRecord[]);
  }
}
