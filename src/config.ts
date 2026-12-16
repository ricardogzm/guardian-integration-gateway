import { z } from 'zod';
import { decodeKey } from './fieldCipher.ts';
import { MOCK_AI_MODES } from './mockAiClient.ts';

const bool = z
  .enum(['true', 'false', '1', '0'])
  .transform((v) => v === 'true' || v === '1');

// setTimeout and AbortSignal.timeout overflow past 2^31-1 ms (about 24.8 days):
// larger values fire after 1 ms or throw, so cap every timer setting.
const MAX_TIMER_MS = 2_147_483_647;

const EnvSchema = z.object({
  PORT: z.coerce.number().int().min(0).max(65535).default(3000),
  AUDIT_LOG_PATH: z.string().min(1).default('./data/audit-log.json'),
  AUDIT_ENCRYPTION_KEY: z
    .string({ error: 'AUDIT_ENCRYPTION_KEY is required. Generate one with: openssl rand -base64 32' })
    .refine(
      (v) => {
        try {
          decodeKey(v);
          return true;
        } catch {
          return false; // Reported as the message below; the key value is never echoed.
        }
      },
      { message: 'AUDIT_ENCRYPTION_KEY must be exactly 32 bytes, canonical base64 (openssl rand -base64 32)' },
    ),
  MAX_MESSAGE_LENGTH: z.coerce.number().int().positive().default(4000),

  AI_TIMEOUT_MS: z.coerce.number().int().positive().max(MAX_TIMER_MS).default(5000),
  MOCK_AI_DELAY_MS: z.coerce.number().int().min(0).max(MAX_TIMER_MS).default(2000),
  MOCK_AI_MODE: z.enum(MOCK_AI_MODES).default('success'),
  MOCK_AI_FAILURE_RATE: z.coerce.number().min(0).max(1).default(0.5),

  CIRCUIT_FAILURE_THRESHOLD: z.coerce.number().int().positive().default(3),
  CIRCUIT_RESET_TIMEOUT_MS: z.coerce.number().int().min(0).max(MAX_TIMER_MS).default(30_000),

  /** Exposes POST /__mock/ai-mode to flip the mock AI between modes at runtime. Demo only. */
  ENABLE_MOCK_CONTROLS: bool.default(false),
});

export type Config = z.infer<typeof EnvSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  // Treat VAR= and VAR="  " as unset. Otherwise z.coerce.number() turns them
  // into 0, and CIRCUIT_RESET_TIMEOUT_MS= would silently disable the cool-down.
  const present = Object.fromEntries(
    Object.entries(env).filter(([, v]) => v !== undefined && v.trim() !== ''),
  );
  const result = EnvSchema.safeParse(present);
  if (!result.success) {
    const problems = result.error.issues.map((i) => `  - ${i.path.join('.')}: ${i.message}`);
    throw new Error(`Invalid configuration:\n${problems.join('\n')}`);
  }
  return result.data;
}
