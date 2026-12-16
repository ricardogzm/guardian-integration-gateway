import { randomUUID } from 'node:crypto';
import { auditAad, type AiOutcome, type AuditRecord, type JsonFileAuditLog } from './auditLog.ts';
import { CircuitOpenError, type CircuitBreaker } from './circuitBreaker.ts';
import type { FieldCipher } from './fieldCipher.ts';
import type { Logger } from './logger.ts';
import { AiServiceError, type AiClient } from './mockAiClient.ts';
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
      } else if (error instanceof AiServiceError) {
        logger.warn('ai_call_failed', { requestId, error: describeError(error) });
        result = { ...base, outcome: 'upstream_error', answer: FALLBACK_ANSWER };
      } else {
        // Not an upstream failure: a bug in our own code. Let it reach the
        // 500 handler instead of passing it off as "Service Busy".
        throw error;
      }
    }

    // Step 3: audit log.
    const latencyMs = this.#now() - startedAt;
    const bound = {
      id: requestId,
      timestamp: new Date(startedAt).toISOString(),
      userId: input.userId,
      redactedMessage: sanitized,
      aiOutcome: result.outcome satisfies AiOutcome,
    };
    const record: AuditRecord = {
      ...bound,
      originalMessage: cipher.encrypt(input.message, auditAad(bound)),
      redactions,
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

/** "message <- cause <- cause", so a timeout's underlying reason is not lost. */
function describeError(error: unknown): string {
  const parts: string[] = [];
  for (let e: unknown = error; e !== undefined && parts.length < 5; e = (e as Error).cause) {
    parts.push(e instanceof Error ? `${e.name}: ${e.message}` : String(e));
    if (!(e instanceof Error)) break;
  }
  return parts.join(' <- ');
}
