import { describe, expect, it } from "vitest";
import { normalize, sanitize } from "./sanitizer.js";

const E = "<REDACTED: EMAIL>";
const C = "<REDACTED: CREDIT_CARD>";
const S = "<REDACTED: SSN>";

describe("sanitize: emails", () => {
  it.each([
    ["jane.doe@example.com", E],
    ["Contact: JANE+test@mail.example.co.uk.", `Contact: ${E}.`],
    ["o'neil_99@sub-domain.example.org", E],
    ["josé@correo.mx", E],
    ["jane (at) example.com", E],
    ["jane [at] example.com", E],
    ["jane @ example.com", E],
    // Code review: spaced-out and spelled-out forms.
    ["john . doe @ example . com", E],
    ["john at example dot com", E],
    ["john (dot) doe [at] example (dot) co (dot) uk", E],
    ["mail jane@example.com. Next sentence", `mail ${E}. Next sentence`],
    ["two: a@b.io, c@d.io", `two: ${E}, ${E}`],
  ])("redacts %j", (input, expected) => {
    expect(sanitize(input).sanitized).toBe(expected);
  });

  it.each([
    "@handle on social",
    "price is 5 @ store",
    "user@localhost",
    "a@b",
    "I am at home. Call me later",
    "meet me at the station dot",
    "look at example.com for details",
  ])(
    "leaves %j untouched",
    (input) => {
      expect(sanitize(input).sanitized).toBe(input);
    },
  );
});

describe("sanitize: credit cards", () => {
  it.each([
    ["4111111111111111", C], // Visa test number
    ["4111 1111 1111 1111", C],
    ["4111-1111-1111-1111", C],
    ["5500 0000 0000 0004", C], // Mastercard
    ["3782 822463 10005", C], // Amex, 15 digits
    ["6011000990139424", C], // Discover
    ["card 4111111111111112 (typo)", `card ${C} (typo)`], // fails Luhn, still redacted
    ["4111111111111", C], // 13 digits
    ["4111111111111111111", C], // 19 digits
    ["4111 1111 1111 1111 123", C], // 4-4-4-4-3
    ["3056 930902 5904", C], // Diners 4-6-4
    ["41 11 11 11 11 11 11 11", C], // unusual grouping: safety-net pass
    // Code review: separators beyond a single space or "-".
    ["4111.1111.1111.1111", C],
    ["4111–1111–1111–1111", C], // en dash
    ["4111  1111  1111  1111", C], // double spaces
    ["4111 - 1111 - 1111 - 1111", C],
    ["4111/1111/1111/1111", C],
    ["4111_1111_1111_1111", C],
    ["4111\n1111\n1111\n1111", C], // across lines
  ])("redacts %j", (input, expected) => {
    expect(sanitize(input).sanitized).toBe(expected);
  });

  it.each([
    "order 123456789012", // 12 digits: too short for a card
    "id 41111111111111111111", // 20 digits: too long
    "call +1 555 123 4567", // phone number
  ])("does not treat %j as a card", (input) => {
    expect(sanitize(input).redactions.CREDIT_CARD).toBe(0);
  });
});

describe("sanitize: SSNs", () => {
  it.each([
    ["123-45-6789", S],
    ["123 45 6789", S],
    ["123.45.6789", S],
    ["123456789", S], // 9 bare digits
    ["ssn:123456789.", `ssn:${S}.`],
    // Security review: separators no longer have to match each other.
    ["123-45 6789", S],
    ["123 45-6789", S],
    ["12345-6789", S],
    ["123-456789", S],
    // Code review: dots, Unicode dashes, slashes, double spaces.
    ["123–45–6789", S], // en dash
    ["123—45—6789", S], // em dash
    ["123 - 45 - 6789", S],
    ["123/45/6789", S],
  ])("redacts %j", (input, expected) => {
    expect(sanitize(input).sanitized).toBe(expected);
  });

  it.each([
    "12345678", // 8 digits
    "1234567890", // 10 digits
    "123-456-789", // wrong grouping (3-3-3)
    "call 555-123-4567", // US phone number (3-3-4)
    "zip 79901",
  ])("leaves %j untouched", (input) => {
    expect(sanitize(input).sanitized).toBe(input);
  });
});

describe("sanitize: evasion attempts", () => {
  it("normalizes fullwidth digits and @ before matching", () => {
    expect(sanitize("ssn １２３-４５-６７８９ mail jane＠example.com").sanitized).toBe(
      `ssn ${S} mail ${E}`,
    );
  });

  it("removes zero-width characters hidden inside numbers and emails", () => {
    const zwsp = "​";
    const zwj = "‍";
    const softHyphen = "­";
    const input = `4111${zwsp}1111${zwj}1111${softHyphen}1111 and 123${zwsp}45${zwsp}6789 and ja${zwsp}ne@exa${zwj}mple.com`;
    expect(sanitize(input).sanitized).toBe(`${C} and ${S} and ${E}`);
  });

  it.each([
    ["Arabic-Indic", "١٢٣-٤٥-٦٧٨٩", "٤١١١ ١١١١ ١١١١ ١١١١"],
    ["Extended Arabic-Indic (Persian)", "۱۲۳-۴۵-۶۷۸۹", "۴۱۱۱ ۱۱۱۱ ۱۱۱۱ ۱۱۱۱"],
    ["Devanagari", "१२३-४५-६७८९", "४१११ ११११ ११११ ११११"],
    ["Bengali", "১২৩-৪৫-৬৭৮৯", "৪১১১ ১১১১ ১১১১ ১১১১"],
  ])("maps %s digits to ASCII before matching (security review)", (_script, ssn, card) => {
    const result = sanitize(`ssn ${ssn} card ${card}`);
    expect(result.sanitized).toBe(`ssn ${S} card ${C}`);
  });

  it("removes bidi override characters", () => {
    expect(sanitize("‮123-45-6789‬").sanitized).toBe(S);
  });
});

describe("sanitize: mixed content and counts", () => {
  it("redacts every type in one message and counts them", () => {
    const result = sanitize(
      "I'm jane@example.com, card 4111 1111 1111 1111, SSN 123-45-6789, backup 987654321.",
    );
    expect(result.sanitized).toBe(`I'm ${E}, card ${C}, SSN ${S}, backup ${S}.`);
    expect(result.redactions).toEqual({ EMAIL: 1, CREDIT_CARD: 1, SSN: 2 });
  });

  it("does not let a card swallow the digits of an SSN that follows it", () => {
    // Regression: found by the Docker smoke test. A greedy card pattern took
    // "4111 1111 1111 1111 123" (19 digits) and left "-45-6789" unredacted.
    expect(sanitize("4111 1111 1111 1111 123-45-6789").sanitized).toBe(`${C} ${S}`);
    expect(sanitize("4111-1111-1111-1111 123 45 6789").sanitized).toBe(`${C} ${S}`);
    expect(sanitize("4111111111111111 123456789").sanitized).toBe(`${C} ${S}`);
  });

  it("does not split an email's digits into an SSN", () => {
    expect(sanitize("123456789@example.com").sanitized).toBe(E);
  });

  it("returns a clean message unchanged with zero counts", () => {
    expect(sanitize("Hello, what are your opening hours?")).toEqual({
      sanitized: "Hello, what are your opening hours?",
      redactions: { EMAIL: 0, CREDIT_CARD: 0, SSN: 0 },
    });
  });

  it("is safe to call repeatedly (global regex state does not leak)", () => {
    for (let i = 0; i < 3; i += 1) {
      expect(sanitize("123-45-6789").sanitized).toBe(S);
    }
  });
});

describe("sanitize: ReDoS resistance", () => {
  it.each([
    ["long local part without @", "a".repeat(4000)],
    ["many dots", "a.".repeat(2000)],
    ["almost-email", `${"a".repeat(2000)}@${"b".repeat(1990)}`],
    ["digits with separators", "1 ".repeat(2000)],
    ["only digits", "1".repeat(4000)],
    // Code review: NFKC expands "㍿" to 4 letters, so 4000 of them become 16000.
    ["NFKC expansion to letters", "㍿".repeat(4000)],
    ["local parts separated by dots", "a.".repeat(8000)],
    ["word 'at' repeated", "a at ".repeat(3200)],
    ["word 'dot' repeated", "a dot ".repeat(2700)],
    ["separator soup", "1 - ".repeat(4000)],
  ])("handles worst-case input quickly: %s", (_name, input) => {
    const start = performance.now();
    sanitize(input);
    expect(performance.now() - start).toBeLessThan(250);
  });
});

describe("normalize", () => {
  it("applies NFKC and strips format characters", () => {
    expect(normalize("ｆｕｌｌ​width﻿")).toBe("fullwidth");
  });
});
