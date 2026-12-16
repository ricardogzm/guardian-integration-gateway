import { z } from 'zod';
import { MOCK_AI_MODES } from './mockAiClient.ts';

const bool = z
  .enum(['true', 'false', '1', '0'])
  .transform((v) => v === 'true' || v === '1');

const EnvSchema = z.object({
  PORT: z.coerce.number().int().min(0).max(65535).default(3000),
  AUDIT_LOG_PATH: z.string().min(1).default('./data/audit-log.json'),
  AUDIT_ENCRYPTION_KEY: z
    .string({ error: 'AUDIT_ENCRYPTION_KEY is required. Generate one with: openssl rand -base64 32' })
    .refine((v) => Buffer.from(v.trim(), 'base64').length === 32, {
      message: 'AUDIT_ENCRYPTION_KEY must be 32 bytes, base64-encoded (openssl rand -base64 32)',
    }),
  MAX_MESSAGE_LENGTH: z.coerce.number().int().positive().default(4000),

  AI_TIMEOUT_MS: z.coerce.number().int().positive().default(5000),
  MOCK_AI_DELAY_MS: z.coerce.number().int().min(0).default(2000),
  MOCK_AI_MODE: z.enum(MOCK_AI_MODES).default('success'),
  MOCK_AI_FAILURE_RATE: z.coerce.number().min(0).max(1).default(0.5),

  CIRCUIT_FAILURE_THRESHOLD: z.coerce.number().int().positive().default(3),
  CIRCUIT_RESET_TIMEOUT_MS: z.coerce.number().int().min(0).default(30_000),

  /** Exposes POST /__mock/ai-mode to flip the mock AI between modes at runtime. Demo only. */
  ENABLE_MOCK_CONTROLS: bool.default(false),
});

export type Config = z.infer<typeof EnvSchema>;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const result = EnvSchema.safeParse(env);
  if (!result.success) {
    const problems = result.error.issues.map((i) => `  - ${i.path.join('.')}: ${i.message}`);
    throw new Error(`Invalid configuration:\n${problems.join('\n')}`);
  }
  return result.data;
}
