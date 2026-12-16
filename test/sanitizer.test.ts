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

  test('fails closed on longer runs too: 20 digits are redacted whole', () => {
    assert.equal(redact('tracking 12345678901234567890'), 'tracking <REDACTED: CREDIT_CARD>');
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

  for (const [name, input, expected] of [
    ['SSN with en dashes', 'ssn 123\u201345\u20136789', 'ssn <REDACTED: SSN>'],
    ['SSN with zero-width space', 'ssn 123-\u200B45-6789', 'ssn <REDACTED: SSN>'],
    ['SSN with soft hyphen inside', 'ssn 1234\u00AD56789', 'ssn <REDACTED: SSN>'],
    ['SSN with slashes', 'ssn 123/45/6789', 'ssn <REDACTED: SSN>'],
    ['SSN with double spaces', 'ssn 123  45  6789', 'ssn <REDACTED: SSN>'],
    ['card with em dashes', '4111\u20141111\u20141111\u20141111', '<REDACTED: CREDIT_CARD>'],
    ['card with minus signs', '4111\u22121111\u22121111\u22121111', '<REDACTED: CREDIT_CARD>'],
    ['card with spaced dashes', '4111 - 1111 - 1111 - 1111', '<REDACTED: CREDIT_CARD>'],
    ['card with zero-width spaces', '4111\u200B1111\u200B1111\u200B1111', '<REDACTED: CREDIT_CARD>'],
    ['card with non-breaking spaces', '4111\u00A01111\u00A01111\u00A01111', '<REDACTED: CREDIT_CARD>'],
    ['Diners 4-6-4', '3056 930902 5904', '<REDACTED: CREDIT_CARD>'],
    ['18-digit 4-4-4-4-2, nothing left over', '6011 1111 1111 1111 12', '<REDACTED: CREDIT_CARD>'],
    ['email with accented local part', 'jos\u00E9@example.com', '<REDACTED: EMAIL>'],
    ['email with Unicode domain', 'user@m\u00FCnchen.de', '<REDACTED: EMAIL>'],
    ['email with punycode TLD', 'user@example.xn--p1ai', '<REDACTED: EMAIL>'],
    ["email with an apostrophe", "o'connor@example.com", '<REDACTED: EMAIL>'],
    ['email with zero-width space', 'jane@\u200Bexample.com', '<REDACTED: EMAIL>'],
    // Round 2: digits from other scripts (typed natively on Arabic, Persian, Hindi keyboards).
    ['Arabic-Indic card', '\u0664\u0661\u0661\u0661'.repeat(4), '<REDACTED: CREDIT_CARD>'],
    ['Persian card, grouped', '\u06F4\u06F1\u06F1\u06F1 \u06F1\u06F1\u06F1\u06F1 \u06F1\u06F1\u06F1\u06F1 \u06F1\u06F1\u06F1\u06F1', '<REDACTED: CREDIT_CARD>'],
    ['Devanagari SSN', '\u0967\u0968\u0969-\u096A\u096B-\u096C\u096D\u096E\u096F', '<REDACTED: SSN>'],
    ['Bengali SSN', '\u09E7\u09E8\u09E9\u09EA\u09EB\u09EC\u09ED\u09EE\u09EF', '<REDACTED: SSN>'],
    ['math-bold digits SSN', '\u{1D7CF}\u{1D7D0}\u{1D7D1}-\u{1D7D2}\u{1D7D3}-\u{1D7D4}\u{1D7D5}\u{1D7D6}\u{1D7D7}', '<REDACTED: SSN>'],
    // Round 2: invisible or combining characters outside \p{Cf}.
    ['SSN with variation selector', '1\uFE0F23-45-6789', '<REDACTED: SSN>'],
    ['SSN with combining grapheme joiner', '123\u034F45\u034F6789', '<REDACTED: SSN>'],
    ['SSN with Hangul filler', '123\u316445\u31646789', '<REDACTED: SSN>'],
    ['SSN with NUL bytes', '123\x0045\x006789', '<REDACTED: SSN>'],
    ['card as keycap emoji', '4\uFE0F\u20E31\uFE0F\u20E31\uFE0F\u20E31\uFE0F\u20E3 1111 1111 1111', '<REDACTED: CREDIT_CARD>'],
    ['card with combining underlines', '4\u03321\u03321\u03321\u0332 1111 1111 1111', '<REDACTED: CREDIT_CARD>'],
    ['card with braille blanks', '4111\u28001111\u28001111\u28001111', '<REDACTED: CREDIT_CARD>'],
    // Round 2: separators outside the old whitelist.
    ['card with underscores', '4111_1111_1111_1111', '<REDACTED: CREDIT_CARD>'],
    ['card with commas', '4111,1111,1111,1111', '<REDACTED: CREDIT_CARD>'],
    ['card with bullets', '4111\u20221111\u20221111\u20221111', '<REDACTED: CREDIT_CARD>'],
    ['card with double dashes', '4111--1111--1111--1111', '<REDACTED: CREDIT_CARD>'],
    ['card with triple spaces', '4111   1111   1111   1111', '<REDACTED: CREDIT_CARD>'],
    ['card split across lines', '4111 1111\n1111 1111', '<REDACTED: CREDIT_CARD>'],
    ['SSN with modifier minus', '123\u02D745\u02D76789', '<REDACTED: SSN>'],
    ['SSN with hyphen bullet', '123\u204345\u20436789', '<REDACTED: SSN>'],
    ['SSN with heavy minus', '123\u279645\u27966789', '<REDACTED: SSN>'],
    ['SSN with middle dots', '123\u00B745\u00B76789', '<REDACTED: SSN>'],
    ['SSN with colons', '123:45:6789', '<REDACTED: SSN>'],
    ['SSN with fraction slashes', '123\u204445\u20446789', '<REDACTED: SSN>'],
    ['9 digits, unusual grouping', '12-3456-789', '<REDACTED: SSN>'],
    // Round 2: email forms.
    ['email with ideographic full stop', 'john@example\u3002com', '<REDACTED: EMAIL>'],
    ['email with halfwidth ideographic stop', 'john@example\uFF61com', '<REDACTED: EMAIL>'],
    ['email with combining mark in domain', 'john@exa\u0332mple.com', '<REDACTED: EMAIL>'],
    ['email with many labels', 'x@a.b.c.d.e.f.g.h.i.example.com', '<REDACTED: EMAIL>'],
    ['email with RFC 5322 local chars', "john!doe#x$y&z*w=v?u^t\x60s{r|q}p~o/n@example.com", '<REDACTED: EMAIL>'],
    ['email with Devanagari vowel signs', '\u0930\u093E\u092E@example.com', '<REDACTED: EMAIL>'],
    ['email with IDN domain', 'raam@\u0909\u0926\u093E\u0939\u0930\u0923.\u092D\u093E\u0930\u0924', '<REDACTED: EMAIL>'],
    ['email with quoted local part', '"john doe"@example.com', '<REDACTED: EMAIL>'],
    ['email with uppercase punycode TLD', 'user@example.XN--P1AI', '<REDACTED: EMAIL>'],
    ['email with 70-char local part', `${'a'.repeat(70)}@example.com`, '<REDACTED: EMAIL>'],
    // Round 3: combining marks after separators ("underline text" generators mark every character).
    ['card underlined throughout', [...'4111 1111 1111 1111'].map((c) => `${c}\u0332`).join(''), '<REDACTED: CREDIT_CARD>'],
    ['SSN struck through throughout', [...'123-45-6789'].map((c) => `${c}\u0336`).join(''), '<REDACTED: SSN>'],
    ['SSN with accents after dashes', '123-\u030145-\u03016789', '<REDACTED: SSN>'],
    // Round 3: long separators.
    ['card with 4 spaces', '4111    1111    1111    1111', '<REDACTED: CREDIT_CARD>'],
    ['card with spaced double dashes', '4111 -- 1111 -- 1111 -- 1111', '<REDACTED: CREDIT_CARD>'],
    ['card across a CRLF blank line', '4111 1111\r\n\r\n1111 1111', '<REDACTED: CREDIT_CARD>'],
    ['card wrapped onto an indented line', '4111 1111\n    1111 1111', '<REDACTED: CREDIT_CARD>'],
    ['card in a quoted reply', '4111 1111\r\n>  1111 1111', '<REDACTED: CREDIT_CARD>'],
    ['SSN with private-use separators', '123\uE00045\uE0006789', '<REDACTED: SSN>'],
    // Round 3: digit look-alikes outside \p{Nd} that NFKC leaves alone.
    ['card in dingbat circled digits', '\u2779\u2776\u2776\u2776 \u2776\u2776\u2776\u2776 \u2776\u2776\u2776\u2776 \u2776\u2776\u2776\u2776', '<REDACTED: CREDIT_CARD>'],
    ['SSN in sans-serif circled digits', '\u278A\u278B\u278C-\u278D\u278E-\u278F\u2790\u2791\u2792', '<REDACTED: SSN>'],
    ['SSN in Hangzhou numerals', '\u3021\u3022\u3023-\u3024\u3025-\u3026\u3027\u3028\u3029', '<REDACTED: SSN>'],
    // Round 3: quoted local parts.
    ['email with escaped quote in quoted local', '"john\\"doe"@example.com', '<REDACTED: EMAIL>'],
    ['email with 65-char quoted local', `"${'a'.repeat(65)}"@example.com`, '<REDACTED: EMAIL>'],
  ] as const) {
    test(`evasion: ${name}`, () => {
      assert.equal(redact(input), expected);
    });
  }

  describe('PII next to other numbers is never left half-visible', () => {
    for (const [input, expected] of [
      ['4111 1111 1111 1111\n123-45-6789', '<REDACTED: CREDIT_CARD>'],
      ['3782 822463 10005\n4111 1111 1111 1111', '<REDACTED: CREDIT_CARD>'],
      ['2026-01-01 4111 1111 1111 1111', '<REDACTED: CREDIT_CARD>'],
      ['Ref 1234567890123 4111 1111 1111 1111', 'Ref <REDACTED: CREDIT_CARD>'],
      ['call 555 123 4567 4111 1111 1111 1111', 'call <REDACTED: CREDIT_CARD>'],
      ['room 1 123-45-6789 ok', 'room 1 <REDACTED: SSN> ok'],
    ] as const) {
      test(JSON.stringify(input), () => {
        const out = redact(input);
        assert.equal(out, expected);
        assert.ok(!/1111|6789|10005/.test(out));
      });
    }
  });

  describe('an email touching a number takes nothing from it', () => {
    for (const [input, expected, counts] of [
      ['4111 1111 1111 1111.john@example.com', '<REDACTED: CREDIT_CARD> <REDACTED: EMAIL>', { EMAIL: 1, CREDIT_CARD: 1, SSN: 0 }],
      ['My card is 4111 1111 1111 1111/john@example.com', 'My card is <REDACTED: CREDIT_CARD> <REDACTED: EMAIL>', { EMAIL: 1, CREDIT_CARD: 1, SSN: 0 }],
      ['3782 822463 10005.john@example.com', '<REDACTED: CREDIT_CARD> <REDACTED: EMAIL>', { EMAIL: 1, CREDIT_CARD: 1, SSN: 0 }],
      ['My SSN is 123 45 6789.john@example.com', 'My SSN is <REDACTED: SSN> <REDACTED: EMAIL>', { EMAIL: 1, CREDIT_CARD: 0, SSN: 1 }],
      ['john@example.xn--p1ai-4111 1111 1111 1111', '<REDACTED: EMAIL> <REDACTED: CREDIT_CARD>', { EMAIL: 1, CREDIT_CARD: 1, SSN: 0 }],
      ['123456789@example.com', '<REDACTED: EMAIL>', { EMAIL: 1, CREDIT_CARD: 0, SSN: 0 }],
    ] as const) {
      test(JSON.stringify(input), () => {
        const r = sanitize(input);
        assert.equal(r.sanitized, expected);
        assert.deepEqual(r.redactions, counts);
        assert.ok(!/[0-9]/.test(r.sanitized.replace(/My (card|SSN) is /, '')));
      });
    }
  });

  describe('leaves ordinary numbers alone', () => {
    for (const text of [
      'Call me at (555) 123-4567 or 555-987-6543.',
      'Meeting 2024-03-01 10:30, room 12, floor 3.',
      'Version 1.2.3.4, IP 192.168.1.1',
      'Order 12345 shipped 2024/03/01.',
      'I paid $1,234.56 on 03/04.',
      'Room 12.\n\nWe were 34 people.',
    ]) {
      test(text, () => assert.equal(redact(text), text));
    }
  });

  test('known trade-off: a 9-digit amount reads as an SSN', () => {
    assert.equal(redact('Total 1,234,567.89'), 'Total <REDACTED: SSN>');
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
      '1 - '.repeat(12_500),
      `${'a'.repeat(64)}@${`${'1'.repeat(63)}.`.repeat(8)}!`.repeat(10),
      '\uFDFA'.repeat(4_000), // expands 18x under NFKC
      '!'.repeat(50_000), // local-part characters with no @
      `${'a!'.repeat(25_000)}@`,
      `a@${'b-'.repeat(25_000)}`,
      `a@${'b.'.repeat(25_000)}1`,
      '"'.repeat(50_000),
      '1 ,'.repeat(16_000),
      '1,,,,'.repeat(10_000),
      '\u0661 '.repeat(25_000),
      '1\u0332'.repeat(25_000),
      ` \u0332`.repeat(25_000),
      `1${' '.repeat(50_000)}x`,
      `1${' -'.repeat(25_000)}`,
      '"a\\"'.repeat(12_500), // escaped quotes, never closed with @
      `${'1 '.repeat(20_000)}a@b.cc`,
      '\u2776 '.repeat(25_000),
    ];
    for (const input of inputs) {
      const start = performance.now();
      sanitize(input);
      const ms = performance.now() - start;
      assert.ok(ms < 250, `took ${ms.toFixed(1)}ms on a ${input.length}-char input`);
    }
  });
});
