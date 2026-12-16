/**
 * PII sanitizer.
 *
 * Replaces emails, credit card numbers and SSNs with `<REDACTED: TYPE>`.
 *
 * Design rules:
 * - Fail closed. A false positive costs a little context; a false negative
 *   sends PII to a third party. When in doubt, redact.
 * - Normalize before matching (see `normalizeForMatching`), so other
 *   scripts' digits, circled and dingbat digits, invisible characters and
 *   combining marks cannot split or disguise PII.
 * - Numbers are judged as whole runs, never cut mid-way. A "run" is digits
 *   joined by short separators (spaces, punctuation, symbols). Cutting a run
 *   at an arbitrary length is how a card regex ends up eating the start of
 *   the next number and leaving the rest of it visible.
 * - Emails and numbers are found on the same text, then redacted together.
 *   Where an email and a number overlap ("4111 1111 1111 1111.john@x.com"),
 *   the union is redacted, so neither pass can strand part of the other.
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
// Combining marks on digits and separators: keycaps "4⃣", and "underline
// text" generators that put U+0332 after every character, spaces included.
// Marks on letters stay ("josé", "राम").
const MARKS_ON_NUMBERS = /(?<=[0-9\s\p{P}\p{S}])\p{M}+/gu;
// Digit look-alikes that NFKC leaves alone and that are not \p{Nd}:
// dingbat / negative / double circled digits, ideographic zero, Hangzhou numerals.
const DIGIT_LOOKALIKES: ReadonlyMap<string, string> = new Map([
  ...rangeMap(0x2776, 0x277f, 1), // ❶-❿
  ...rangeMap(0x2780, 0x2789, 1), // ➀-➉
  ...rangeMap(0x278a, 0x2793, 1), // ➊-➓
  ...rangeMap(0x24f5, 0x24fe, 1), // ⓵-⓾
  ...rangeMap(0x24eb, 0x24f4, 11), // ⓫-⓴
  ...rangeMap(0x3021, 0x3029, 1), // 〡-〩
  ...[0x24ff, 0x1f10b, 0x1f10c, 0x3007].map((cp) => [String.fromCodePoint(cp), '0'] as const),
]);
const DIGIT_LOOKALIKE = new RegExp(`[${[...DIGIT_LOOKALIKES.keys()].join('')}]`, 'gu');

function rangeMap(from: number, to: number, firstValue: number): [string, string][] {
  const out: [string, string][] = [];
  for (let cp = from; cp <= to; cp++) out.push([String.fromCodePoint(cp), String(firstValue + cp - from)]);
  return out;
}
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
 *   4. Circled and dingbat digits ("❹", "➊") -> ASCII digits.
 *   5. Drop combining marks on digits and separators.
 *   6. Ideographic full stops -> ".".
 * Side effect: emoji built with zero-width joiners or variation selectors
 * reach the AI as their separate parts.
 */
export function normalizeForMatching(input: string): string {
  return input
    .normalize('NFKC')
    .replace(INVISIBLE, '')
    .replace(NON_ASCII_DIGIT, toAsciiDigit)
    .replace(DIGIT_LOOKALIKE, (ch) => DIGIT_LOOKALIKES.get(ch) ?? ch)
    .replace(MARKS_ON_NUMBERS, '')
    .replace(IDEOGRAPHIC_DOT, '.');
}

// ---------------------------------------------------------------------------
// Emails
// ---------------------------------------------------------------------------

// Every character RFC 5322 allows unquoted in a local part, plus any Unicode
// letter, mark or digit (internationalized addresses: "josé@", "राम@").
const LOCAL = String.raw`[\p{L}\p{M}\p{N}!#$%&'*+/=?^_\x60{|}~.\-]`;
const LABEL = String.raw`[\p{L}\p{M}\p{N}\-]+`;
// Quoted local part: "john doe"@, with backslash escapes ("john\"doe"@).
// Bounded so a message full of escaped quotes stays linear.
const QUOTED_LOCAL = String.raw`"(?:\\.|[^"\\\n]){1,256}"`;
// The lookbehind pins the match to the start of the local part, so a long
// local part is redacted whole (not just its last 64 chars) and each run of
// local-part characters is scanned once (linear time).
const EMAIL = new RegExp(
  String.raw`(?:(?<!${LOCAL})${LOCAL}+|${QUOTED_LOCAL})@(?:${LABEL}\.)+(?:[xX][nN]--[A-Za-z0-9\-]+|[\p{L}\p{M}]{2,})`,
  'gu',
);

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

// Between two digits: any amount of whitespace (line breaks and indentation
// included), punctuation, symbols, or private-use/unassigned characters.
// Covers "-", "–", "_", ":", "·", "•", "/", "⠀", " -- ", "\r\n\r\n", "\n    ", "\n> ".
// Unbounded is still linear: a separator never contains a digit.
const SEP = String.raw`[\s\p{P}\p{S}\p{Co}\p{Cn}]+`;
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

interface Span {
  start: number;
  end: number;
  type: PiiType;
}

function* matchSpans(text: string, pattern: RegExp, offset = 0): Generator<[number, number, string]> {
  for (const m of text.matchAll(pattern)) yield [offset + m.index, offset + m.index + m[0].length, m[0]];
}

function countDigits(run: string): number {
  let digits = 0;
  for (const ch of run) if (ch >= '0' && ch <= '9') digits += 1;
  return digits;
}

/** Every number span that is PII, judged on the whole run. */
function* numberSpans(text: string): Generator<Span> {
  for (const [start, end, run] of matchSpans(text, DIGIT_RUN)) {
    const digits = countDigits(run);
    // 13+ digits: card-length. Redact the whole run, whatever its layout,
    // even if it is really two numbers side by side. Nothing leaks.
    if (digits >= CARD_MIN_DIGITS) yield { start, end, type: 'CREDIT_CARD' };
    // Exactly 9 digits, however grouped: an SSN per the spec.
    else if (digits === SSN_DIGITS) yield { start, end, type: 'SSN' };
    // Shorter or 10-12 digits: an SSN may still sit inside ("1 123-45-6789").
    else for (const [s, e] of matchSpans(run, SSN_IN_RUN, start)) yield { start: s, end: e, type: 'SSN' };
  }
}

export function sanitize(input: string): SanitizeResult {
  const redactions: Record<PiiType, number> = { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 };
  const text = normalizeForMatching(input);

  const emails: Span[] = [...matchSpans(text, EMAIL)].map(([start, end]) => ({ start, end, type: 'EMAIL' }));
  // A number wholly inside an email ("123456789@x.com") is part of that email.
  // A number that only overlaps one is kept, and the two merge below.
  const numbers = [...numberSpans(text)].filter(
    (n) => !emails.some((e) => e.start <= n.start && n.end <= e.end),
  );
  const spans = [...emails, ...numbers].sort((a, b) => a.start - b.start);

  // Merge overlapping spans into groups, then replace each group with one
  // placeholder per PII type it contains.
  let out = '';
  let cursor = 0;
  for (let i = 0; i < spans.length; ) {
    let end = spans[i]!.end;
    const types: PiiType[] = [];
    const groupStart = spans[i]!.start;
    for (; i < spans.length && spans[i]!.start < end; i++) {
      const span = spans[i]!;
      end = Math.max(end, span.end);
      redactions[span.type] += 1;
      if (!types.includes(span.type)) types.push(span.type);
    }
    out += text.slice(cursor, groupStart) + types.map((t) => `<REDACTED: ${t}>`).join(' ');
    cursor = end;
  }
  out += text.slice(cursor);

  return { sanitized: out, redactions };
}
