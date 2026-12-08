/**
 * PII sanitizer: replaces emails, credit card numbers and SSNs with
 * `<REDACTED: TYPE>` before a message leaves this service.
 *
 * Design choices (see docs/SECURITY.md):
 * - Over-redaction beats leaking: any 13–19 digit run is treated as a card,
 *   without requiring a valid Luhn checksum, because a mistyped card number is
 *   still sensitive. Any 9 digits grouped 3-2-4 (or not grouped) are an SSN,
 *   even when that also looks like a ZIP+4 code.
 * - Separators: digit groups may be split by 1–3 spaces, dots, dashes
 *   (including Unicode hyphens, en/em dashes and minus), slashes or
 *   underscores, each one independent of the others.
 * - Evasion resistance: input is NFKC-normalized (fullwidth "１２３" becomes
 *   "123"), invisible format characters (zero-width spaces, joiners, soft
 *   hyphens, bidi controls, BOM) are removed, and every Unicode decimal digit
 *   (Arabic-Indic "١٢٣", Devanagari "१२३", ...) is mapped to ASCII.
 * - Standard card groupings are matched first so a card never swallows the
 *   digits of an SSN written next to it.
 * - ReDoS safety: every repetition is bounded, so each match attempt does a
 *   bounded amount of work and the whole scan is linear in the input length.
 *   Callers must cap the length of the *normalized* text (normalization can
 *   make a string several times longer). Timing tests cover worst cases.
 */

export type RedactionType = "EMAIL" | "CREDIT_CARD" | "SSN";

export interface SanitizeResult {
  sanitized: string;
  redactions: Record<RedactionType, number>;
}

// Unicode "Cf" (format): zero-width space/joiners, BOM, soft hyphen, bidi
// controls, word joiner, etc. Hidden inside a number or an email, they split
// it so a regex no longer matches while it still reads the same.
const INVISIBLE = /\p{Cf}/gu;

// Any decimal digit in any script that is not ASCII 0-9.
const NON_ASCII_DIGIT = /(?![0-9])\p{Nd}/gu;
const DECIMAL_DIGIT = /^\p{Nd}$/u;
const digitCache = new Map<string, string>();

/** Maps a Unicode decimal digit to "0"–"9". Unicode digits come in runs of ten. */
function toAsciiDigit(char: string): string {
  const cached = digitCache.get(char);
  if (cached !== undefined) return cached;
  const code = char.codePointAt(0) ?? 0;
  let start = code;
  while (DECIMAL_DIGIT.test(String.fromCodePoint(start - 1))) start -= 1;
  const ascii = String((code - start) % 10);
  digitCache.set(char, ascii);
  return ascii;
}

// Separator between digit groups: 1–3 of space, dot, dash-like, slash or underscore.
const SEP = String.raw`[\s.\-‐-―−\/_]{1,3}`;

// --- Email -------------------------------------------------------------------
// Local part ("."-separated atoms), an "@" (or "(at)", "[at]", " at "), then
// 1–8 domain labels and a TLD. Dots may also be written " . ", "(dot)",
// "[dot]" or " dot ". Every quantifier is bounded (RFC limits: 64 for the
// local part, 63 per label).
const ATOM = String.raw`[\p{L}\p{N}!#%&'*+=?^_{|}~\-]{1,64}`;
const LABEL = String.raw`[\p{L}\p{N}\-]{1,63}`;
const DOT = String.raw`(?:\.|\s{1,3}\.\s{1,3}|\s{0,3}[(\[]dot[)\]]\s{0,3}|\s{1,3}dot\s{1,3})`;
const AT = String.raw`(?:\s{0,3}@\s{0,3}|\s{0,3}[(\[]at[)\]]\s{0,3}|\s{1,3}at\s{1,3})`;
const EMAIL = new RegExp(
  String.raw`${ATOM}(?:${DOT}${ATOM}){0,8}${AT}(?:${LABEL}${DOT}){1,8}\p{L}{2,24}(?![\p{L}\p{N}])`,
  "giu",
);

// The plain-word forms must come together ("jane at example dot com"), or
// "I am at home dot" style text with only " at " would look like an email.
// With "@", "(at)" or "[at]", any dot form is enough.
function looksLikeEmail(match: string): boolean {
  return /[@([]/.test(match) || /\sdot\s/i.test(match);
}

// --- Cards -------------------------------------------------------------------
// Pass 1: contiguous 13–19 digits, or the standard groupings 4-4-4-4
// (Visa, Mastercard, Discover), 4-4-4-4-3 (19 digits) and 4-6-4 / 4-6-5
// (Diners, Amex). The optional 19-digit tail is only taken when no more
// digits follow, so in "4111 1111 1111 1111 123-45-6789" the "123" stays
// with the SSN.
const CREDIT_CARD = new RegExp(
  String.raw`(?<!\d)(?:\d{13,19}|\d{4}${SEP}\d{4}${SEP}\d{4}${SEP}\d{4}(?:${SEP}\d{3}(?!(?:${SEP})?\d))?|\d{4}${SEP}\d{6}${SEP}\d{4,5})(?!\d)`,
  "g",
);

// Pass 2 (safety net, after SSNs): any other 13–19 digits with separators
// in unusual places, e.g. "41 11 11 11 11 11 11 11".
const CREDIT_CARD_LOOSE = new RegExp(String.raw`(?<!\d)\d(?:(?:${SEP})?\d){12,18}(?!\d)`, "g");

// --- SSN ---------------------------------------------------------------------
// 9 digits as AAA-GG-SSSS, each separator optional and independent
// ("123-45 6789", "12345-6789"), not touching other digits.
const SSN = new RegExp(String.raw`(?<!\d)\d{3}(?:${SEP})?\d{2}(?:${SEP})?\d{4}(?!\d)`, "g");

const PATTERNS: readonly [RedactionType, RegExp, ((match: string) => boolean)?][] = [
  // Order matters: emails first (they may contain digits), then well-formed
  // card numbers, then SSNs, then loosely grouped card numbers.
  ["EMAIL", EMAIL, looksLikeEmail],
  ["CREDIT_CARD", CREDIT_CARD],
  ["SSN", SSN],
  ["CREDIT_CARD", CREDIT_CARD_LOOSE],
];

/** NFKC, invisible characters removed, all decimal digits as ASCII. */
export function normalize(input: string): string {
  return input.normalize("NFKC").replace(INVISIBLE, "").replace(NON_ASCII_DIGIT, toAsciiDigit);
}

export function sanitize(input: string): SanitizeResult {
  const redactions: Record<RedactionType, number> = { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 };
  let sanitized = normalize(input);

  for (const [type, pattern, accept] of PATTERNS) {
    sanitized = sanitized.replace(pattern, (match) => {
      if (accept && !accept(match)) return match;
      redactions[type] += 1;
      return `<REDACTED: ${type}>`;
    });
  }

  return { sanitized, redactions };
}
