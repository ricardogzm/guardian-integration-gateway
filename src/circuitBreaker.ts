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
 * Results are tied to the state they were admitted in. Every transition
 * bumps an epoch; a call that settles in a later epoch is ignored. So a slow
 * call from before a trip cannot close the breaker early, and cannot count
 * against it after it has recovered.
 */

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitBreakerOptions {
  /** Consecutive failures that trip the breaker. */
  failureThreshold: number;
  /** How long to stay OPEN before letting a trial call through. */
  resetTimeoutMs: number;
  /**
   * Which errors count as the dependency failing. Defaults to all. Pass a
   * filter so a bug in our own code is not mistaken for an outage: it
   * neither counts toward tripping nor uses up the HALF_OPEN trial.
   */
  isFailure?: (error: unknown) => boolean;
  /** Injectable clock, for tests. Defaults to a monotonic clock, so wall-clock (NTP) jumps cannot stretch or skip the cool-down. */
  now?: () => number;
  /**
   * Observer for transitions. It runs inside execute(), so if it throws, the
   * error reaches the caller (loudly, not swallowed). Keep it side-effect only.
   */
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

interface Ticket {
  epoch: number;
  isTrial: boolean;
}

export class CircuitBreaker {
  readonly #threshold: number;
  readonly #resetTimeoutMs: number;
  readonly #now: () => number;
  readonly #isFailure: (error: unknown) => boolean;
  readonly #onStateChange: CircuitBreakerOptions['onStateChange'];

  #state: CircuitState = 'CLOSED';
  #consecutiveFailures = 0;
  #openedAt = 0;
  #trialInFlight = false;
  #epoch = 0;

  constructor(options: CircuitBreakerOptions) {
    if (!Number.isInteger(options.failureThreshold) || options.failureThreshold < 1) {
      throw new RangeError('failureThreshold must be a positive integer');
    }
    if (!Number.isFinite(options.resetTimeoutMs) || options.resetTimeoutMs < 0) {
      throw new RangeError('resetTimeoutMs must be a finite number >= 0');
    }
    this.#threshold = options.failureThreshold;
    this.#resetTimeoutMs = options.resetTimeoutMs;
    this.#now = options.now ?? (() => performance.now());
    this.#isFailure = options.isFailure ?? (() => true);
    this.#onStateChange = options.onStateChange;
  }

  /**
   * Runs `fn` through the breaker. `fn` must enforce its own timeout: a call
   * that never settles would hold the HALF_OPEN trial forever.
   */
  async execute<T>(fn: () => Promise<T>): Promise<T> {
    const ticket = this.#admit();
    let result: T;
    try {
      result = await fn();
    } catch (error) {
      let counts: boolean;
      try {
        counts = this.#isFailure(error);
      } catch (filterError) {
        // A broken filter must not hold the HALF_OPEN trial forever.
        this.#release(ticket);
        throw filterError;
      }
      if (counts) this.#settle(false, ticket);
      else this.#release(ticket);
      throw error;
    }
    this.#settle(true, ticket);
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

  /** Lets the call through or throws. The ticket records the epoch and whether this is the HALF_OPEN trial. */
  #admit(): Ticket {
    this.#refresh();
    switch (this.#state) {
      case 'CLOSED':
        return { epoch: this.#epoch, isTrial: false };
      case 'OPEN':
        throw new CircuitOpenError(this.#retryAfterMs());
      case 'HALF_OPEN':
        if (this.#trialInFlight) throw new CircuitOpenError(0);
        this.#trialInFlight = true;
        return { epoch: this.#epoch, isTrial: true };
    }
  }

  #settle(ok: boolean, ticket: Ticket): void {
    if (ticket.isTrial) {
      // Only one trial exists and nothing else moves the state while it runs.
      this.#trialInFlight = false;
      if (ok) this.#close();
      else this.#open();
      return;
    }
    // Admitted in an earlier epoch: the breaker has moved on since.
    if (ticket.epoch !== this.#epoch) return;

    if (ok) {
      this.#consecutiveFailures = 0;
    } else {
      this.#consecutiveFailures += 1;
      if (this.#consecutiveFailures >= this.#threshold) this.#open();
    }
  }

  /** The call ended with an error that is not the dependency's fault: no verdict either way. */
  #release(ticket: Ticket): void {
    if (ticket.isTrial) this.#trialInFlight = false; // the next call becomes the trial
  }

  /** OPEN becomes HALF_OPEN lazily, once the reset timeout has passed. */
  #refresh(): void {
    if (this.#state === 'OPEN' && this.#retryAfterMs() === 0) {
      this.#transition('HALF_OPEN');
    }
  }

  /** Whole milliseconds, rounded up: the monotonic clock is fractional, and 0 must mean "now". */
  #retryAfterMs(): number {
    return Math.max(0, Math.ceil(this.#openedAt + this.#resetTimeoutMs - this.#now()));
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
    this.#epoch += 1;
    this.#onStateChange?.(from, to);
  }
}
