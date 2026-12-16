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
 * - Input is normalized first (see `normalizeForMatching`), so Unicode
 *   look-alikes and invisible characters cannot split or disguise PII.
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

// Invisible format characters: zero-width space/joiners, soft hyphen, BOM, bidi marks.
// "123-​45-6789" must not dodge the SSN pattern.
const INVISIBLE = /\p{Cf}/gu;
// Every Unicode dash (en, em, non-breaking hyphen...) plus the minus sign becomes "-".
const DASHES = /[\p{Pd}−]/gu;

/**
 * NFKC (full-width "１２３" -> "123", NBSP -> space), then drop invisible
 * characters and fold dashes. The output is what gets matched and what the
 * AI sees. Side effect: emoji built with zero-width joiners split into their parts.
 */
export function normalizeForMatching(input: string): string {
  return input.normalize('NFKC').replace(INVISIBLE, '').replace(DASHES, '-');
}

// Unicode letters and digits allowed, so "josé@example.com" and "user@münchen.de"
// are caught. Punycode TLDs ("xn--p1ai") too. Lengths bounded per RFC 5321.
const EMAIL =
  /[\p{L}\p{N}._%+'-]{1,64}@(?:[\p{L}\p{N}-]{1,63}\.){1,8}(?:xn--[A-Za-z0-9-]{1,59}|\p{L}{2,63})/gu;

// Separator between digit groups: up to two spaces, or one of . / - with an
// optional space on each side ("4111 - 1111"). Mixing is allowed.
const SEP = String.raw`(?:\s?[./-]\s?|\s{1,2})`;

// Any 13-19 digits in a row, with or without separators between them. This
// covers every card layout (Visa 4-4-4-4, Amex 4-6-5, Diners 4-6-4, 19-digit
// 4-4-4-4-3, ...) without listing them, so none can be missed or half-redacted.
const CREDIT_CARD = new RegExp(String.raw`(?<!\d)\d(?:${SEP}?\d){12,18}(?!\d)`, 'gu');

// SSNs: 123-45-6789 (any separator above), or any standalone run of exactly 9 digits.
const SSN = new RegExp(String.raw`(?<!\d)(?:\d{3}${SEP}\d{2}${SEP}\d{4}|\d{9})(?!\d)`, 'gu');

const RULES: readonly Rule[] = [
  { type: 'EMAIL', pattern: EMAIL },
  { type: 'CREDIT_CARD', pattern: CREDIT_CARD },
  { type: 'SSN', pattern: SSN },
];

export function sanitize(input: string): SanitizeResult {
  const redactions: Record<PiiType, number> = { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 };

  let sanitized = normalizeForMatching(input);
  for (const { type, pattern } of RULES) {
    sanitized = sanitized.replace(pattern, () => {
      redactions[type] += 1;
      return `<REDACTED: ${type}>`;
    });
  }

  return { sanitized, redactions };
}
