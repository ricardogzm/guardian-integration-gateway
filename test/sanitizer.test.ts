import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { sanitize } from '../src/sanitizer.ts';

const redact = (s: string) => sanitize(s).sanitized;

describe('sanitize: emails', () => {
  test('redacts plain and tagged addresses', () => {
    assert.equal(redact('mail john@example.com now'), 'mail <REDACTED: EMAIL> now');
    assert.equal(redact('jane.doe+billing@mail.example.co.uk'), '<REDACTED: EMAIL>');
  });

  test('redacts several in one message and counts them', () => {
    const r = sanitize('a@b.io, c@d.org; e_f@g-h.net');
    assert.equal(r.sanitized, '<REDACTED: EMAIL>, <REDACTED: EMAIL>; <REDACTED: EMAIL>');
    assert.equal(r.redactions.EMAIL, 3);
  });

  test('an email made of digits is one EMAIL, not an SSN', () => {
    const r = sanitize('123456789@example.com');
    assert.equal(r.sanitized, '<REDACTED: EMAIL>');
    assert.deepEqual(r.redactions, { EMAIL: 1, CREDIT_CARD: 0, SSN: 0 });
  });

  test('leaves a lone @ handle alone', () => {
    assert.equal(redact('ping @support on chat'), 'ping @support on chat');
  });
});

describe('sanitize: credit cards', () => {
  for (const card of [
    '4111111111111111',
    '4111 1111 1111 1111',
    '4111-1111-1111-1111',
    '4111.1111.1111.1111',
    '4111 1111-1111.1111', // mixed separators
    '378282246310005', // Amex, solid
    '3782 822463 10005', // Amex, grouped
    '6011 1111 1111 1111 117', // 19 digits
    '4222222222222', // 13 digits
  ]) {
    test(`redacts ${card}`, () => {
      const r = sanitize(`card: ${card}.`);
      assert.equal(r.sanitized, 'card: <REDACTED: CREDIT_CARD>.');
      assert.deepEqual(r.redactions, { EMAIL: 0, CREDIT_CARD: 1, SSN: 0 });
    });
  }

  test('fails closed: redacts a card-shaped number even if Luhn fails', () => {
    assert.equal(redact('1234 5678 9012 3456'), '<REDACTED: CREDIT_CARD>');
  });

  test('does not match inside a longer digit run (20 digits)', () => {
    assert.equal(redact('tracking 12345678901234567890'), 'tracking 12345678901234567890');
  });
});

describe('sanitize: SSNs', () => {
  for (const ssn of ['123-45-6789', '123 45 6789', '123.45.6789', '123456789']) {
    test(`redacts ${ssn}`, () => {
      const r = sanitize(`ssn ${ssn}!`);
      assert.equal(r.sanitized, 'ssn <REDACTED: SSN>!');
      assert.deepEqual(r.redactions, { EMAIL: 0, CREDIT_CARD: 0, SSN: 1 });
    });
  }

  test('ignores 8 and 10 digit runs', () => {
    assert.equal(redact('order 12345678 phone 5551234567'), 'order 12345678 phone 5551234567');
  });

  test('a 9-digit run glued to letters still counts', () => {
    assert.equal(redact('id:123456789x'), 'id:<REDACTED: SSN>x');
  });
});

describe('sanitize: mixed and evasive input', () => {
  test('redacts every type in one message', () => {
    const r = sanitize(
      'I am bob@corp.com, SSN 078-05-1120, card 5500 0000 0000 0004. Call 555-0100.',
    );
    assert.equal(
      r.sanitized,
      'I am <REDACTED: EMAIL>, SSN <REDACTED: SSN>, card <REDACTED: CREDIT_CARD>. Call 555-0100.',
    );
    assert.deepEqual(r.redactions, { EMAIL: 1, CREDIT_CARD: 1, SSN: 1 });
  });

  test('full-width digits are normalized and caught', () => {
    assert.equal(redact('ssn １２３-４５-６７８９'), 'ssn <REDACTED: SSN>');
  });

  test('leaves clean text untouched', () => {
    const text = 'What is the refund policy for order #4521 placed on 2024-03-01?';
    const r = sanitize(text);
    assert.equal(r.sanitized, text);
    assert.deepEqual(r.redactions, { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 });
  });

  test('stays fast on hostile input (no ReDoS)', () => {
    const inputs = [
      'a'.repeat(50_000),
      `${'a.'.repeat(25_000)}@`,
      `a@${'a.'.repeat(25_000)}`,
      '1 '.repeat(25_000),
      '1-'.repeat(25_000),
    ];
    for (const input of inputs) {
      const start = performance.now();
      sanitize(input);
      const ms = performance.now() - start;
      assert.ok(ms < 250, `took ${ms.toFixed(1)}ms on a ${input.length}-char input`);
    }
  });
});
