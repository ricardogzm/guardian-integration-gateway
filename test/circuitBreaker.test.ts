import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { CircuitBreaker, CircuitOpenError, type CircuitState } from '../src/circuitBreaker.ts';

function setup(threshold = 3, resetTimeoutMs = 1000) {
  let time = 0;
  const transitions: string[] = [];
  const breaker = new CircuitBreaker({
    failureThreshold: threshold,
    resetTimeoutMs,
    now: () => time,
    onStateChange: (from: CircuitState, to: CircuitState) => transitions.push(`${from}->${to}`),
  });
  return {
    breaker,
    transitions,
    advance: (ms: number) => {
      time += ms;
    },
  };
}

const ok = () => Promise.resolve('ok');
const boom = () => Promise.reject(new Error('boom'));

async function failTimes(breaker: CircuitBreaker, n: number) {
  for (let i = 0; i < n; i++) await assert.rejects(breaker.execute(boom), /boom/);
}

describe('CircuitBreaker', () => {
  test('stays CLOSED below the threshold', async () => {
    const { breaker } = setup();
    await failTimes(breaker, 2);
    assert.equal(breaker.snapshot().state, 'CLOSED');
    assert.equal(breaker.snapshot().consecutiveFailures, 2);
  });

  test('a success resets the count: failures must be in a row', async () => {
    const { breaker } = setup();
    await failTimes(breaker, 2);
    await breaker.execute(ok);
    await failTimes(breaker, 2);
    assert.equal(breaker.snapshot().state, 'CLOSED');
  });

  test('opens on the 3rd consecutive failure', async () => {
    const { breaker, transitions } = setup();
    await failTimes(breaker, 3);
    assert.equal(breaker.snapshot().state, 'OPEN');
    assert.deepEqual(transitions, ['CLOSED->OPEN']);
  });

  test('when OPEN, rejects at once without calling the dependency', async () => {
    const { breaker } = setup();
    await failTimes(breaker, 3);
    let called = false;
    await assert.rejects(
      breaker.execute(async () => {
        called = true;
        return 'x';
      }),
      (err: unknown) => err instanceof CircuitOpenError && err.retryAfterMs === 1000,
    );
    assert.equal(called, false);
  });

  test('after the reset timeout, a successful trial closes it', async () => {
    const { breaker, advance, transitions } = setup();
    await failTimes(breaker, 3);
    advance(1000);
    assert.equal(breaker.snapshot().state, 'HALF_OPEN');
    assert.equal(await breaker.execute(ok), 'ok');
    assert.equal(breaker.snapshot().state, 'CLOSED');
    assert.equal(breaker.snapshot().consecutiveFailures, 0);
    assert.deepEqual(transitions, ['CLOSED->OPEN', 'OPEN->HALF_OPEN', 'HALF_OPEN->CLOSED']);
  });

  test('a failed trial re-opens it and restarts the timer', async () => {
    const { breaker, advance } = setup();
    await failTimes(breaker, 3);
    advance(1000);
    await failTimes(breaker, 1);
    assert.equal(breaker.snapshot().state, 'OPEN');
    assert.equal(breaker.snapshot().retryAfterMs, 1000);
  });

  test('HALF_OPEN lets exactly one trial through', async () => {
    const { breaker, advance } = setup();
    await failTimes(breaker, 3);
    advance(1000);

    let release!: (v: string) => void;
    const trial = breaker.execute(() => new Promise<string>((r) => (release = r)));
    await assert.rejects(breaker.execute(ok), CircuitOpenError);
    release('done');
    assert.equal(await trial, 'done');
    assert.equal(breaker.snapshot().state, 'CLOSED');
  });

  test('a late success from before the trip does not reset newer failures', async () => {
    // Fails on a breaker that only ignores late results while OPEN.
    const { breaker, advance } = setup();
    let release!: (v: string) => void;
    const slow = breaker.execute(() => new Promise<string>((r) => (release = r)));
    await failTimes(breaker, 3);
    advance(1000);
    await breaker.execute(ok); // recovered: CLOSED
    await failTimes(breaker, 2);
    release('late');
    await slow;
    assert.equal(breaker.snapshot().consecutiveFailures, 2);
  });

  test('errors rejected by isFailure do not count', async () => {
    const breaker = new CircuitBreaker({
      failureThreshold: 1,
      resetTimeoutMs: 1000,
      isFailure: (e) => !(e instanceof TypeError),
    });
    await assert.rejects(breaker.execute(() => Promise.reject(new TypeError('our bug'))), TypeError);
    assert.equal(breaker.snapshot().state, 'CLOSED');
    await failTimes(breaker, 1);
    assert.equal(breaker.snapshot().state, 'OPEN');
  });

  test('an error rejected by isFailure frees the HALF_OPEN trial without a verdict', async () => {
    let time = 0;
    const breaker = new CircuitBreaker({
      failureThreshold: 1,
      resetTimeoutMs: 1000,
      now: () => time,
      isFailure: (e) => !(e instanceof TypeError),
    });
    await failTimes(breaker, 1);
    time += 1000;
    await assert.rejects(breaker.execute(() => Promise.reject(new TypeError('our bug'))), TypeError);
    assert.equal(breaker.snapshot().state, 'HALF_OPEN');
    assert.equal(await breaker.execute(ok), 'ok'); // the next call is the trial
    assert.equal(breaker.snapshot().state, 'CLOSED');
  });

  test('a late failure from before the trip does not count after recovery', async () => {
    const { breaker, advance } = setup();
    let fail!: (e: Error) => void;
    const slow = breaker.execute(() => new Promise<string>((_, r) => (fail = r)));
    await failTimes(breaker, 3);
    advance(1000);
    await breaker.execute(ok); // trial succeeds: CLOSED again
    fail(new Error('late timeout'));
    await assert.rejects(slow, /late timeout/);
    assert.deepEqual(breaker.snapshot(), { state: 'CLOSED', consecutiveFailures: 0, retryAfterMs: 0 });
  });

  test('a throwing isFailure filter does not wedge the HALF_OPEN trial', async () => {
    let time = 0;
    const breaker = new CircuitBreaker({
      failureThreshold: 1,
      resetTimeoutMs: 1000,
      now: () => time,
      isFailure: (e) => {
        if ((e as Error).message === 'odd') throw new Error('filter bug');
        return true;
      },
    });
    await failTimes(breaker, 1);
    time += 1000;
    await assert.rejects(breaker.execute(() => Promise.reject(new Error('odd'))), /filter bug/);
    assert.equal(await breaker.execute(ok), 'ok');
    assert.equal(breaker.snapshot().state, 'CLOSED');
  });

  test('retryAfterMs is a whole number with the real (fractional) monotonic clock', async () => {
    const breaker = new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 1000 });
    await failTimes(breaker, 1);
    const { retryAfterMs } = breaker.snapshot();
    assert.ok(Number.isInteger(retryAfterMs) && retryAfterMs > 0 && retryAfterMs <= 1000, String(retryAfterMs));
  });

  test('rejects a bad threshold or reset timeout', () => {
    assert.throws(() => new CircuitBreaker({ failureThreshold: 0, resetTimeoutMs: 1 }), RangeError);
    assert.throws(() => new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: Infinity }), RangeError);
  });
});
