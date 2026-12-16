/**
 * PII sanitizer.
 *
 * Replaces emails, credit card numbers and SSNs with `<REDACTED: TYPE>`.
 *
 * Design rules:
 * - Fail closed. A false positive costs a little context; a false negative
 *   sends PII to a third party. When in doubt, redact.
 * - Normalize before matching (see `normalizeForMatching`), so Unicode
 *   look-alikes, other scripts' digits and invisible characters cannot split
 *   or disguise PII.
 * - Numbers are judged as whole runs, never cut mid-way. A "run" is digits
 *   joined by short separators (spaces, punctuation, symbols). Cutting a run
 *   at an arbitrary length is how a card regex ends up eating the start of
 *   the next number and leaving the rest of it visible.
 * - Emails go first (they can contain digits), then numbers.
 * - No ReDoS: every repetition is either bounded or anchored with a
 *   lookbehind so each run is scanned from its start only once.
 */

export type PiiType = 'EMAIL' | 'CREDIT_CARD' | 'SSN';

export interface SanitizeResult {
  sanitized: string;
  redactions: Record<PiiType, number>;
}

// ---------------------------------------------------------------------------
// Normalization
// ---------------------------------------------------------------------------

// Characters that render as nothing: format chars (zero-width space, soft
// hyphen, BOM, bidi marks), default-ignorables (variation selectors, the
// combining grapheme joiner, Hangul fillers), and control chars other than
// tab and newlines.
const INVISIBLE = /[\p{Cf}\p{Default_Ignorable_Code_Point}\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/gu;
// Decimal digits from any script other than ASCII: Arabic-Indic "٤", Devanagari "४", ...
const NON_ASCII_DIGIT = /[^\P{Nd}0-9]/gu;
// Combining marks stuck to a digit: keycaps "4⃣", underlines "4̲".
const MARKS_AFTER_DIGIT = /(?<=[0-9])\p{M}+/gu;
// Ideographic full stops, which IDNA treats as dots in domain names.
const IDEOGRAPHIC_DOT = /[。．｡]/gu;

const digitValueCache = new Map<string, string>();

/**
 * ASCII value of any Unicode decimal digit. Unicode encodes every script's
 * digits as contiguous runs of 0-9, so the value is the distance from the
 * start of the run, mod 10 (some runs hold several 0-9 sets back to back).
 */
function toAsciiDigit(ch: string): string {
  const cached = digitValueCache.get(ch);
  if (cached) return cached;
  let start = ch.codePointAt(0)!;
  while (/\p{Nd}/u.test(String.fromCodePoint(start - 1))) start -= 1;
  const ascii = String((ch.codePointAt(0)! - start) % 10);
  digitValueCache.set(ch, ascii);
  return ascii;
}

/**
 * The text that gets matched, and that the AI sees:
 *   1. NFKC: full-width "１２３" -> "123", NBSP -> space, math digits -> ASCII.
 *   2. Drop invisible characters.
 *   3. Every script's digits -> ASCII digits.
 *   4. Drop combining marks attached to digits.
 *   5. Ideographic full stops -> ".".
 * Side effect: emoji built with zero-width joiners or variation selectors
 * reach the AI as their separate parts.
 */
export function normalizeForMatching(input: string): string {
  return input
    .normalize('NFKC')
    .replace(INVISIBLE, '')
    .replace(NON_ASCII_DIGIT, toAsciiDigit)
    .replace(MARKS_AFTER_DIGIT, '')
    .replace(IDEOGRAPHIC_DOT, '.');
}

// ---------------------------------------------------------------------------
// Emails
// ---------------------------------------------------------------------------

// Every character RFC 5322 allows unquoted in a local part, plus any Unicode
// letter, mark or digit (internationalized addresses: "josé@", "राम@").
const LOCAL = String.raw`[\p{L}\p{M}\p{N}!#$%&'*+/=?^_\x60{|}~.\-]`;
const LABEL = String.raw`[\p{L}\p{M}\p{N}\-]+`;
// The lookbehind pins the match to the start of the local part, so a long
// local part is redacted whole (not just its last 64 chars) and each run of
// local-part characters is scanned once (linear time).
const EMAIL = new RegExp(
  String.raw`(?:(?<!${LOCAL})${LOCAL}+|"[^"\n]{1,64}")@(?:${LABEL}\.)+(?:[xX][nN]--[A-Za-z0-9\-]+|[\p{L}\p{M}]{2,})`,
  'gu',
);

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

// Between two digits: 1-3 characters of whitespace (including line breaks),
// punctuation or symbols. Covers "-", "–", "_", ":", "·", "•", "/", "⠀", "  ", " - ".
const SEP = String.raw`[\s\p{P}\p{S}]{1,3}`;
// A whole number run. Separators never contain digits, so there is exactly
// one way to match a run: linear time.
const DIGIT_RUN = new RegExp(String.raw`(?<![0-9])[0-9](?:(?:${SEP})?[0-9])*`, 'gu');
// An SSN inside a shorter run: 123-45-6789 (any separator) or exactly 9 digits in a row.
const SSN_IN_RUN = new RegExp(
  String.raw`(?<![0-9])(?:[0-9]{3}${SEP}[0-9]{2}${SEP}[0-9]{4}|[0-9]{9})(?![0-9])`,
  'gu',
);

const CARD_MIN_DIGITS = 13;
const SSN_DIGITS = 9;

export function sanitize(input: string): SanitizeResult {
  const redactions: Record<PiiType, number> = { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 };
  const redact = (type: PiiType) => {
    redactions[type] += 1;
    return `<REDACTED: ${type}>`;
  };

  let sanitized = normalizeForMatching(input).replace(EMAIL, () => redact('EMAIL'));

  sanitized = sanitized.replace(DIGIT_RUN, (run) => {
    let digits = 0;
    for (const ch of run) if (ch >= '0' && ch <= '9') digits += 1;
    // 13+ digits: card-length. Redact the whole run, whatever its layout,
    // even if it is really two numbers side by side. Nothing leaks.
    if (digits >= CARD_MIN_DIGITS) return redact('CREDIT_CARD');
    // Exactly 9 digits, however grouped: an SSN per the spec.
    if (digits === SSN_DIGITS) return redact('SSN');
    // Shorter or 10-12 digits: an SSN may still sit inside ("1 123-45-6789").
    return run.replace(SSN_IN_RUN, () => redact('SSN'));
  });

  return { sanitized, redactions };
}
