import { randomUUID } from 'node:crypto';
import type { AiOutcome, AuditRecord, JsonFileAuditLog } from './auditLog.ts';
import { CircuitOpenError, type CircuitBreaker } from './circuitBreaker.ts';
import type { FieldCipher } from './fieldCipher.ts';
import type { Logger } from './logger.ts';
import type { AiClient } from './mockAiClient.ts';
import { sanitize, type PiiType } from './sanitizer.ts';

export const FALLBACK_ANSWER = 'Service Busy';

export interface InquiryInput {
  userId: string;
  message: string;
}

export type InquiryResult = {
  requestId: string;
  redactedMessage: string;
  redactions: Record<PiiType, number>;
} & (
  | { outcome: 'success'; answer: string }
  | { outcome: 'upstream_error'; answer: typeof FALLBACK_ANSWER }
  | { outcome: 'circuit_open'; answer: typeof FALLBACK_ANSWER; retryAfterMs: number }
);

export interface InquiryServiceDeps {
  ai: AiClient;
  breaker: CircuitBreaker;
  cipher: FieldCipher;
  auditLog: Pick<JsonFileAuditLog, 'append'>;
  logger: Logger;
  aiTimeoutMs: number;
  now?: () => number;
}

/**
 * The secure inquiry pipeline:
 *   1. Sanitize: strip PII from the message.
 *   2. Ask the AI: only the redacted text leaves this service, and only
 *      through the circuit breaker.
 *   3. Audit: store the original (encrypted) and redacted (plaintext) text.
 *
 * The audit write is not optional. If it fails, the whole request fails, so
 * there is never an AI answer without an audit record.
 */
export class InquiryService {
  readonly #deps: InquiryServiceDeps;
  readonly #now: () => number;

  constructor(deps: InquiryServiceDeps) {
    this.#deps = deps;
    this.#now = deps.now ?? Date.now;
  }

  async handle(input: InquiryInput): Promise<InquiryResult> {
    const { ai, breaker, cipher, auditLog, logger, aiTimeoutMs } = this.#deps;
    const requestId = randomUUID();
    const startedAt = this.#now();

    // Step 1: sanitize.
    const { sanitized, redactions } = sanitize(input.message);
    const base = { requestId, redactedMessage: sanitized, redactions };

    // Step 2: mock AI call, behind the circuit breaker.
    let result: InquiryResult;
    try {
      const answer = await breaker.execute(() =>
        ai.generate(sanitized, AbortSignal.timeout(aiTimeoutMs)),
      );
      result = { ...base, outcome: 'success', answer };
    } catch (error) {
      if (error instanceof CircuitOpenError) {
        result = {
          ...base,
          outcome: 'circuit_open',
          answer: FALLBACK_ANSWER,
          retryAfterMs: error.retryAfterMs,
        };
      } else {
        logger.warn('ai_call_failed', { requestId, error: errorMessage(error) });
        result = { ...base, outcome: 'upstream_error', answer: FALLBACK_ANSWER };
      }
    }

    // Step 3: audit log.
    const latencyMs = this.#now() - startedAt;
    const record: AuditRecord = {
      id: requestId,
      timestamp: new Date(startedAt).toISOString(),
      userId: input.userId,
      originalMessage: cipher.encrypt(input.message, requestId),
      redactedMessage: sanitized,
      redactions,
      aiOutcome: result.outcome satisfies AiOutcome,
      latencyMs,
    };
    await auditLog.append(record);

    // Never log message text, original or redacted. Counts only.
    logger.info('inquiry_handled', {
      requestId,
      userId: input.userId,
      outcome: result.outcome,
      redactions,
      latencyMs,
      circuit: breaker.snapshot().state,
    });

    return result;
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
