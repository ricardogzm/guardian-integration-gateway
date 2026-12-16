/**
 * PII sanitizer.
 *
 * Replaces emails, credit card numbers and SSNs with `<REDACTED: TYPE>`.
 *
 * Design rules:
 * - Fail closed. Any 13-19 digit number in a card-like layout is redacted,
 *   with no Luhn check. A false positive costs a little context; a false
 *   negative leaks PII to a third party.
 * - Order matters. Emails go first (they can contain digits), then cards
 *   (13-19 digits), then SSNs (9 digits). Each pass only sees what earlier
 *   passes left, so a card number is never half-matched as an SSN.
 * - Every quantifier is bounded and digit runs are anchored with lookarounds,
 *   so matching stays linear on hostile input (no ReDoS).
 * - Input is NFKC-normalized first, so full-width digits ("１２３") and other
 *   compatibility characters cannot slip past the ASCII patterns.
 */

export type PiiType = 'EMAIL' | 'CREDIT_CARD' | 'SSN';

export interface SanitizeResult {
  sanitized: string;
  redactions: Record<PiiType, number>;
}

interface Rule {
  type: PiiType;
  pattern: RegExp;
}

// Local part max 64 chars, domain max 253 (RFC 5321). Bounded on purpose.
const EMAIL = /[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,63}/g;

// Card numbers, written as:
//   - a solid run of 13-19 digits
//   - 4-4-4-4 (16) or 4-4-4-4-3 (19) groups
//   - Amex 4-6-5 (15) groups
// Group separators can be a space, dash or dot, and may be mixed
// ("4111 1111-1111.1111"). Mixing is sloppy, not safe, so it still counts.
const SEP = '[ .-]';
const CREDIT_CARD = new RegExp(
  [
    String.raw`(?<!\d)\d{13,19}(?!\d)`,
    String.raw`(?<!\d)\d{4}${SEP}\d{4}${SEP}\d{4}${SEP}\d{4}(?:${SEP}\d{3})?(?!\d)`,
    String.raw`(?<!\d)\d{4}${SEP}\d{6}${SEP}\d{5}(?!\d)`,
  ].join('|'),
  'g',
);

// SSNs: 123-45-6789 (or with spaces/dots), or any standalone run of exactly 9 digits.
const SSN = new RegExp(String.raw`(?<!\d)(?:\d{3}${SEP}\d{2}${SEP}\d{4}|\d{9})(?!\d)`, 'g');

const RULES: readonly Rule[] = [
  { type: 'EMAIL', pattern: EMAIL },
  { type: 'CREDIT_CARD', pattern: CREDIT_CARD },
  { type: 'SSN', pattern: SSN },
];

export function sanitize(input: string): SanitizeResult {
  const redactions: Record<PiiType, number> = { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 };

  let sanitized = input.normalize('NFKC');
  for (const { type, pattern } of RULES) {
    sanitized = sanitized.replace(pattern, () => {
      redactions[type] += 1;
      return `<REDACTED: ${type}>`;
    });
  }

  return { sanitized, redactions };
}
