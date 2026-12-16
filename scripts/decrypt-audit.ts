/**
 * Prints the audit log with the original messages decrypted.
 * Shows that only the key holder can recover what the user typed.
 *
 *   AUDIT_ENCRYPTION_KEY=... node scripts/decrypt-audit.ts [path/to/audit-log.json]
 */
import { readFile } from 'node:fs/promises';
import { auditAad, type AuditRecord } from '../src/auditLog.ts';
import { FieldCipher } from '../src/fieldCipher.ts';

const key = process.env.AUDIT_ENCRYPTION_KEY;
if (!key) {
  console.error('Set AUDIT_ENCRYPTION_KEY to the key the server used.');
  process.exit(1);
}

const path = process.argv[2] ?? process.env.AUDIT_LOG_PATH ?? './data/audit-log.json';
const cipher = FieldCipher.fromBase64(key);
const records = JSON.parse(await readFile(path, 'utf8')) as AuditRecord[];

for (const record of records) {
  let original: string;
  try {
    original = cipher.decrypt(record.originalMessage, auditAad(record));
  } catch (error) {
    // Keep going so every bad record is listed, but exit non-zero at the end.
    original = `<cannot decrypt (tampered, or a different key): ${(error as Error).message}>`;
    process.exitCode = 1;
  }
  console.log(
    JSON.stringify(
      {
        id: record.id,
        timestamp: record.timestamp,
        userId: record.userId,
        aiOutcome: record.aiOutcome,
        original,
        redacted: record.redactedMessage,
      },
      null,
      2,
    ),
  );
}
