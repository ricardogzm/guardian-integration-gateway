/**
 * Circuit breaker for calls to a flaky dependency.
 *
 *   CLOSED ──(N failures in a row)──▶ OPEN ──(resetTimeout elapses)──▶ HALF_OPEN
 *     ▲                                 ▲                                  │
 *     └────────(trial call succeeds)────┼──────────────────────────────────┤
 *                                       └────────(trial call fails)────────┘
 *
 * - CLOSED: calls pass through. A success resets the failure count.
 * - OPEN: calls are rejected at once with CircuitOpenError. The dependency
 *   is never touched, so callers do not wait for its timeout.
 * - HALF_OPEN: exactly one trial call goes through. Everyone else is still
 *   rejected at once until the trial settles.
 *
 * Calls that were admitted while CLOSED but settle after the breaker has
 * tripped are ignored. A late success must not close a breaker that tripped
 * because of newer failures.
 */

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitBreakerOptions {
  /** Consecutive failures that trip the breaker. */
  failureThreshold: number;
  /** How long to stay OPEN before letting a trial call through. */
  resetTimeoutMs: number;
  /** Injectable clock, for tests. */
  now?: () => number;
  onStateChange?: (from: CircuitState, to: CircuitState) => void;
}

export interface CircuitSnapshot {
  state: CircuitState;
  consecutiveFailures: number;
  /** Milliseconds until a trial call is allowed. 0 unless OPEN. */
  retryAfterMs: number;
}

export class CircuitOpenError extends Error {
  readonly retryAfterMs: number;

  constructor(retryAfterMs: number) {
    super('Circuit breaker is open');
    this.name = 'CircuitOpenError';
    this.retryAfterMs = retryAfterMs;
  }
}

export class CircuitBreaker {
  readonly #threshold: number;
  readonly #resetTimeoutMs: number;
  readonly #now: () => number;
  readonly #onStateChange: CircuitBreakerOptions['onStateChange'];

  #state: CircuitState = 'CLOSED';
  #consecutiveFailures = 0;
  #openedAt = 0;
  #trialInFlight = false;

  constructor(options: CircuitBreakerOptions) {
    if (!Number.isInteger(options.failureThreshold) || options.failureThreshold < 1) {
      throw new RangeError('failureThreshold must be a positive integer');
    }
    if (!(options.resetTimeoutMs >= 0)) {
      throw new RangeError('resetTimeoutMs must be >= 0');
    }
    this.#threshold = options.failureThreshold;
    this.#resetTimeoutMs = options.resetTimeoutMs;
    this.#now = options.now ?? Date.now;
    this.#onStateChange = options.onStateChange;
  }

  async execute<T>(fn: () => Promise<T>): Promise<T> {
    const isTrial = this.#admit();
    let result: T;
    try {
      result = await fn();
    } catch (error) {
      this.#settle(false, isTrial);
      throw error;
    }
    this.#settle(true, isTrial);
    return result;
  }

  snapshot(): CircuitSnapshot {
    this.#refresh();
    return {
      state: this.#state,
      consecutiveFailures: this.#consecutiveFailures,
      retryAfterMs: this.#state === 'OPEN' ? this.#retryAfterMs() : 0,
    };
  }

  /** Lets the call through or throws. Returns true if this call is the HALF_OPEN trial. */
  #admit(): boolean {
    this.#refresh();
    switch (this.#state) {
      case 'CLOSED':
        return false;
      case 'OPEN':
        throw new CircuitOpenError(this.#retryAfterMs());
      case 'HALF_OPEN':
        if (this.#trialInFlight) throw new CircuitOpenError(0);
        this.#trialInFlight = true;
        return true;
    }
  }

  #settle(ok: boolean, isTrial: boolean): void {
    if (isTrial) {
      this.#trialInFlight = false;
      if (ok) this.#close();
      else this.#open();
      return;
    }
    // Stale result from a call admitted before the breaker tripped.
    if (this.#state !== 'CLOSED') return;

    if (ok) {
      this.#consecutiveFailures = 0;
    } else {
      this.#consecutiveFailures += 1;
      if (this.#consecutiveFailures >= this.#threshold) this.#open();
    }
  }

  /** OPEN becomes HALF_OPEN lazily, once the reset timeout has passed. */
  #refresh(): void {
    if (this.#state === 'OPEN' && this.#retryAfterMs() === 0) {
      this.#transition('HALF_OPEN');
    }
  }

  #retryAfterMs(): number {
    return Math.max(0, this.#openedAt + this.#resetTimeoutMs - this.#now());
  }

  #open(): void {
    this.#openedAt = this.#now();
    this.#transition('OPEN');
  }

  #close(): void {
    this.#consecutiveFailures = 0;
    this.#transition('CLOSED');
  }

  #transition(to: CircuitState): void {
    const from = this.#state;
    if (from === to) return;
    this.#state = to;
    this.#onStateChange?.(from, to);
  }
}
