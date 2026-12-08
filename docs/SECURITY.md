# Security design

The gateway handles messages that may contain personal data. Its job is to make sure that data does not leak.

## Threat model

| Threat | Mitigation | Where |
|---|---|---|
| PII sent to a third-party AI | Every message is sanitized before the AI call. The AI client only receives the sanitized string. | `src/app.ts`, `src/sanitizer.ts` |
| PII hidden from the regexes (`１２３-４５-６７８９`, `١٢٣-٤٥-٦٧٨٩`, zero-width spaces, bidi overrides, `jane (at) example.com`, `john . doe @ example . com`, `john at example dot com`) | NFKC normalization, all Unicode format characters (`\p{Cf}`) removed, every Unicode decimal digit (`\p{Nd}`: Arabic-Indic, Persian, Devanagari, ...) mapped to ASCII, spaced and spelled-out `@` and `.` forms matched | `src/sanitizer.ts` |
| Separator tricks (`4111.1111.1111.1111`, `4111–1111–1111–1111`, double spaces, `123-45 6789`, `12345-6789`) | Digit groups may be split by 1–3 spaces, dots, ASCII or Unicode dashes, slashes or underscores, each separator independent. ZIP+4 codes are over-redacted on purpose. | `src/sanitizer.ts` |
| Sanitizer false negatives | Over-redaction: any 13–19 digit run is a card, Luhn valid or not, and a loose second pass catches unusual groupings | `src/sanitizer.ts` |
| A card pattern swallowing the next SSN's digits | Standard groupings matched first, then SSN, then the loose card pass (regression test) | `src/sanitizer.test.ts` |
| ReDoS (catastrophic backtracking, or quadratic scans) | Every quantifier is bounded (64-character local part, 63-character labels, 1–3 character separators), so the scan is linear. The 4000-character cap also applies after Unicode normalization, which can make text 4 times longer (`㍿` → `株式会社`). Worst-case timing tests: 16000 normalized characters scan in about 50 ms (it was about 4 s before the fix). | `src/sanitizer.ts`, `src/app.ts` |
| Original message readable at rest | AES-256-GCM with a random 96-bit IV per record. Authenticated, so tampering fails to decrypt. | `src/crypto.ts` |
| An encrypted message copied into another record | The record id is the GCM additional authenticated data | `src/audit-store.ts` |
| Key leak or a weak default key | No default: the service refuses to start without a valid 32-byte key. The key is read from a Docker secret file rather than an env var (`docker inspect` shows env vars). The key file is created with umask 077 and mode 600, owned by the container user (uid 1000). Config errors name the setting, never its value. | `src/config.ts`, `compose.yaml` |
| Audit log corrupted, lost or unbounded | Append-only JSON Lines: one line per record, fsynced, appends serialized through a queue. Existing records are never read, rewritten or kept in memory, so memory and write cost stay constant. A partial last line after a crash is skipped and reported by the reader. | `src/audit-store.ts` |
| Other users on the host reading the audit file | File mode 0600, directory 0700, owned by the unprivileged container user | `src/audit-store.ts`, `Dockerfile` |
| PII in application logs | Logs hold ids, counts and outcomes only, never message text. Values are length-capped and JSON-escaped (no forged log lines). A test asserts no PII appears in the logs. | `src/logger.ts`, `test/secure-inquiry.test.ts` |
| Request answered but not audited | If the audit write fails, the request returns a generic 500 | `src/app.ts` |
| Malformed or malicious input | JSON only (415), 16 KB limit (413), strict JSON (no top-level primitives), a strict Zod schema (unknown keys such as `__proto__` or `role` are rejected), `userId` limited to an opaque id format so no PII is stored in plain text | `src/app.ts` |
| Information disclosure in errors | Validation errors use fixed messages written in the app, never Zod's defaults, so unknown key names (which can themselves be PII) and submitted values are never echoed. Unknown errors return a generic 500 and log only the error type. No `X-Powered-By`. | `src/app.ts` |
| Abuse and brute force | Rate limit of 60 per minute per IP (configurable), IETF `RateLimit` headers, `trust proxy` off so clients cannot spoof their IP with `X-Forwarded-For` | `src/app.ts` |
| Slow or hanging AI provider | Circuit breaker: 3 failures in a row open it, then instant `Service Busy` with `Retry-After`. A 5 s call timeout aborts a hanging call. A single trial call runs in half-open. A generation counter ignores results from calls that started before the last state change, so a slow call cannot close an open circuit. | `src/circuit-breaker.ts` |
| Slowloris-style connections | `headersTimeout` 10 s, `requestTimeout` 30 s | `src/server.ts` |
| Browser-based attacks on the JSON API | helmet: `default-src 'none'`, `frame-ancestors 'none'`, `nosniff`, HSTS, etc. `Cache-Control: no-store`. | `src/app.ts` |
| Container escape or tampering | Non-root `node` user, read-only root filesystem, the only writable path is the data volume, `cap_drop: ALL`, `no-new-privileges`, memory and PID limits, port bound to 127.0.0.1 | `Dockerfile`, `compose.yaml` |
| Supply chain | Base image pinned by digest, frozen lockfile, 4 runtime dependencies, npm/yarn/corepack removed from the runtime image, `pnpm audit`, Grype scan, Dependabot | `Dockerfile`, `.github/` |
| Secrets committed to git | `secrets/`, `data/` and `.env` are git-ignored. `.dockerignore` is an allowlist. gitleaks scans the full history in CI. | `.gitignore`, `.dockerignore`, CI |

## Known limitations (out of scope for this challenge)

- **No authentication.** Anyone who can reach the port can call the API, so it's bound to localhost. A real deployment needs an API key, mTLS or OAuth, and `userId` should come from the token rather than the body.
- **The `#fail` demo trigger** (`MOCK_AI_FAILURE_TRIGGER`) lets any client trip the breaker. It's off by default and only turned on in `compose.yaml` for the local demo.
- **The JSON Lines file** has no rotation or retention policy. A real deployment would ship records to a database or a WORM log store.
- **Key rotation** isn't implemented. Records carry `alg` so a key id can be added later.
- **Regex-based PII detection** can't be perfect. Names, addresses and phone numbers aren't redacted (they weren't required). A production system would add an NER-based detector.
- **The circuit breaker state** lives in memory per process. Several replicas would need shared state (for example Redis).
- **The rate limit** is per process and in memory.
