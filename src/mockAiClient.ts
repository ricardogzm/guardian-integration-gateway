/**
 * Stand-in for an external AI provider.
 *
 * Takes 2 seconds (setTimeout) to answer, like a slow network call. The mode
 * controls the outcome, so the circuit breaker can be shown working:
 *   - success: always answers "Generated Answer"
 *   - failure: always fails, like an upstream 5xx
 *   - random:  fails with probability `failureRate`
 *   - hang:    never answers; only the caller's timeout ends it
 */

export const MOCK_AI_MODES = ['success', 'failure', 'random', 'hang'] as const;
export type MockAiMode = (typeof MOCK_AI_MODES)[number];

export interface AiClient {
  generate(prompt: string, signal?: AbortSignal): Promise<string>;
}

export class AiServiceError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'AiServiceError';
  }
}

export interface MockAiOptions {
  mode: MockAiMode;
  delayMs: number;
  failureRate: number;
  random?: () => number;
}

export class MockAiClient implements AiClient {
  mode: MockAiMode;
  readonly #delayMs: number;
  readonly #failureRate: number;
  readonly #random: () => number;

  constructor(options: MockAiOptions) {
    this.mode = options.mode;
    this.#delayMs = options.delayMs;
    this.#failureRate = options.failureRate;
    this.#random = options.random ?? Math.random;
  }

  generate(_prompt: string, signal?: AbortSignal): Promise<string> {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(new AiServiceError('AI call aborted', { cause: signal.reason }));
        return;
      }

      // Decide the outcome when the call starts, so a mode switch
      // mid-flight does not change a request that is already running.
      const mode = this.mode;
      const fails = mode === 'failure' || (mode === 'random' && this.#random() < this.#failureRate);

      const onAbort = () => {
        clearTimeout(timer);
        const timedOut = (signal?.reason as Error | undefined)?.name === 'TimeoutError';
        reject(new AiServiceError(timedOut ? 'AI call timed out' : 'AI call aborted', { cause: signal?.reason }));
      };

      const timer =
        mode === 'hang'
          ? undefined
          : setTimeout(() => {
              signal?.removeEventListener('abort', onAbort);
              if (fails) reject(new AiServiceError('Mock AI upstream error (simulated 500)'));
              else resolve('Generated Answer');
            }, this.#delayMs);

      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }
}
