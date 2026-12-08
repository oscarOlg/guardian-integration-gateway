/**
 * PII sanitizer: replaces emails, credit card numbers and SSNs with
 * `<REDACTED: TYPE>` before a message leaves this service.
 *
 * Design choices (see docs/SECURITY.md):
 * - Over-redaction beats leaking: any 13–19 digit run (spaces/dashes allowed)
 *   is treated as a card, without requiring a valid Luhn checksum, because a
 *   mistyped card number is still sensitive. Standard groupings are matched
 *   first so a card never swallows the digits of an SSN written next to it.
 * - Evasion resistance: input is NFKC-normalized (fullwidth digits such as
 *   "１２３" become "123") and invisible format characters (zero-width
 *   spaces, joiners, soft hyphens, BOM) are removed before matching.
 * - ReDoS safety: no ambiguous nested quantifiers (no exponential backtracking),
 *   and the request schema caps input length. A test checks worst-case timing.
 */

export type RedactionType = "EMAIL" | "CREDIT_CARD" | "SSN";

export interface SanitizeResult {
  sanitized: string;
  redactions: Record<RedactionType, number>;
}

// Invisible characters that can be hidden inside a number or an email to
// split it so a regex no longer matches, while it still reads the same.
// Unicode "Cf" (format) covers zero-width space/joiners, BOM, soft hyphen,
// bidi controls, word joiner, etc.
const INVISIBLE = /\p{Cf}/gu;

// Email: local part, "@", one or more dot-separated domain labels and a TLD.
// Each label is a single character class followed by a literal dot, so the
// regex cannot backtrack exponentially.
const EMAIL =
  /[\p{L}\p{N}!#$%&'*+/=?^_`{|}~-]+(?:\.[\p{L}\p{N}!#$%&'*+/=?^_`{|}~-]+)*\s*(?:@|\(at\)|\[at\])\s*(?:[\p{L}\p{N}-]+\.)+\p{L}{2,}/giu;

// Cards, pass 1: contiguous 13–19 digits, or the standard groupings
// 4-4-4-4 (Visa, Mastercard, Discover), 4-4-4-4-3 (19 digits) and 4-6-4/4-6-5
// (Diners, Amex), with space or dash separators, not touching other digits.
// The optional 19-digit tail is only taken when no more digits follow, so in
// "4111 1111 1111 1111 123-45-6789" the "123" stays with the SSN.
const CREDIT_CARD =
  /(?<!\d)(?:\d{13,19}|\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}(?:[ -]\d{3}(?![-. ]?\d))?|\d{4}[ -]\d{6}[ -]\d{4,5})(?!\d)/g;

// SSN: 9 digits, either as AAA-GG-SSSS (dash, space or dot separators, used
// consistently) or as a bare run of 9 digits, not touching other digits.
const SSN = /(?<!\d)\d{3}([-. ]?)\d{2}\1\d{4}(?!\d)/g;

// Cards, pass 2 (safety net, after SSNs): any other 13–19 digit run with
// single spaces or dashes in unusual places, e.g. "41 11 11 11 11 11 11 11".
const CREDIT_CARD_LOOSE = /(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)/g;

const PATTERNS: readonly [RedactionType, RegExp][] = [
  // Order matters: emails first (they may contain digits), then well-formed
  // card numbers, then 9-digit SSNs, then loosely grouped card numbers.
  ["EMAIL", EMAIL],
  ["CREDIT_CARD", CREDIT_CARD],
  ["SSN", SSN],
  ["CREDIT_CARD", CREDIT_CARD_LOOSE],
];

export function normalize(input: string): string {
  return input.normalize("NFKC").replace(INVISIBLE, "");
}

export function sanitize(input: string): SanitizeResult {
  const redactions: Record<RedactionType, number> = { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 };
  let sanitized = normalize(input);

  for (const [type, pattern] of PATTERNS) {
    sanitized = sanitized.replace(pattern, () => {
      redactions[type] += 1;
      return `<REDACTED: ${type}>`;
    });
  }

  return { sanitized, redactions };
}

