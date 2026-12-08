# The Guardian Integration Gateway

A secure middleware service built with Node.js, Express 5 and TypeScript. It sits between users and an external AI provider:

1. **Sanitizes** each message. Emails, credit card numbers and SSNs become `<REDACTED: TYPE>` before anything leaves the service.
2. **Calls a mock AI** that takes 2 seconds. The call goes through a **circuit breaker**: after 3 failures in a row, requests get `"Service Busy"` immediately.
3. **Audits** every request to a JSON Lines file (one JSON record per line): the original message **encrypted** with AES-256-GCM, the redacted message in plain text.

Built with Claude as the coding assistant. See [Demo video](#demo-video) and [How AI was used](#how-ai-was-used).

## Demo video

**[docs/demo/guardian-gateway-demo.mp4](docs/demo/guardian-gateway-demo.mp4)** shows the service running locally in Docker: the container starting, PII redaction, the 2-second AI call, the encrypted audit log, and the circuit breaker tripping to an instant "Service Busy". See [docs/demo/README.md](docs/demo/README.md) for how it was recorded.

## Quick start (Docker)

```bash
./scripts/init-secrets.sh        # creates secrets/audit_key.txt (AES-256 key, mode 600, git-ignored; on Linux as a uid other than 1000, run with sudo)
docker compose up --build -d     # http://127.0.0.1:8080
./scripts/demo.sh                # walks through every requirement with curl
```

Try it by hand:

```bash
curl -s -X POST http://127.0.0.1:8080/secure-inquiry \
  -H 'Content-Type: application/json' \
  -d '{"userId":"user-42","message":"I am jane@example.com, card 4111 1111 1111 1111, SSN 123-45-6789"}'
```

```json
{
  "requestId": "66fde4ba-…",
  "status": "ok",
  "sanitizedMessage": "I am <REDACTED: EMAIL>, card <REDACTED: CREDIT_CARD>, SSN <REDACTED: SSN>",
  "redactions": { "EMAIL": 1, "CREDIT_CARD": 1, "SSN": 1 },
  "answer": "Generated Answer: thanks for your inquiry. We received 73 characters."
}
```

To see the circuit breaker, send `#fail` three times. The local compose file turns on this demo trigger (`MOCK_AI_FAILURE_TRIGGER`):

```bash
for i in 1 2 3; do curl -s -X POST http://127.0.0.1:8080/secure-inquiry \
  -H 'Content-Type: application/json' -d '{"userId":"u1","message":"#fail"}'; echo; done   # ~2 s each
curl -s -w ' %{time_total}s\n' -X POST http://127.0.0.1:8080/secure-inquiry \
  -H 'Content-Type: application/json' -d '{"userId":"u1","message":"hello"}'           # instant
# {"requestId":"…","status":"fallback","message":"Service Busy"} 0.003841s
```

To read the audit log, decrypted (auditor only, prints PII):

```bash
docker compose exec gateway cat /app/data/audit-log.jsonl        # encrypted originals
docker compose exec gateway node dist/decrypt-audit.js          # decrypted with the key
```

## API

### `POST /secure-inquiry`

Request (`Content-Type: application/json`, at most 16 KB):

| Field | Rules |
|---|---|
| `userId` | 1–64 characters: letters, digits, `_` or `-`. It's stored in plain text, so it must be an opaque id, not an email. |
| `message` | 1–4000 characters after trimming. |

Unknown fields are rejected.

| Status | When | Body |
|---|---|---|
| 200 | The AI answered | `requestId`, `status: "ok"`, `sanitizedMessage`, `redactions`, `answer` |
| 503 | The AI call failed, or the circuit is open (then also `Retry-After`) | `requestId`, `status: "fallback"`, `message: "Service Busy"` |
| 400 / 413 / 415 | Invalid body, too large, or not JSON | `requestId`, `error` (never echoes submitted values) |
| 429 | Rate limit (60 per minute per IP by default) | `error` |
| 500 | The audit log could not be written (nothing is answered unaudited) | generic `error` |

### `GET /health`

Returns `{ "status": "ok", "circuit": "CLOSED" | "OPEN" | "HALF_OPEN" }`. The container's healthcheck uses it.

## How it works

```
POST /secure-inquiry
  │  rate limit → JSON only, 16 KB → strict Zod schema
  ▼
1. sanitize(message)            src/sanitizer.ts
  │  NFKC + strip invisible chars + any script's digits → ASCII → EMAIL → CREDIT_CARD → SSN → loose CREDIT_CARD
  ▼
2. breaker.execute(ai.generate(sanitized))     src/circuit-breaker.ts, src/mock-ai.ts
  │  CLOSED: call (2 s) ── 3 failures in a row ──► OPEN: reject instantly ("Service Busy")
  │                         after 30 s ──► HALF_OPEN: one trial call ─ ok ─► CLOSED / fail ─► OPEN
  ▼
3. audit.append(...)            src/audit-store.ts, src/crypto.ts
     { userId, redactedMessage (plain), originalMessage (AES-256-GCM, AAD = record id), outcome }
     append-only JSON Lines, one fsynced line per record, mode 0600, serialized queue
```

| File | Role |
|---|---|
| `src/app.ts` | Express app: security middleware, validation, the 3 steps, error handling |
| `src/sanitizer.ts` | PII redaction |
| `src/circuit-breaker.ts` | CLOSED / OPEN / HALF_OPEN breaker with a call timeout |
| `src/mock-ai.ts` | Mock provider: 2 s delay, optional failures |
| `src/crypto.ts` | AES-256-GCM encryptor |
| `src/audit-store.ts` | JSON Lines file "database" |
| `src/config.ts` | Validated environment config. Refuses to start without a key |
| `src/decrypt-audit.ts` | Auditor CLI |

### Configuration

| Variable | Default | |
|---|---|---|
| `AUDIT_ENCRYPTION_KEY_FILE` / `AUDIT_ENCRYPTION_KEY` | (required) | Base64 32-byte key. Use the file (Docker secret). |
| `AUDIT_LOG_PATH` | `data/audit-log.jsonl` | |
| `CIRCUIT_FAILURE_THRESHOLD` | `3` | Failures in a row that open the circuit |
| `CIRCUIT_RESET_TIMEOUT_MS` | `30000` | Time open before a trial call |
| `AI_CALL_TIMEOUT_MS` | `5000` | A hanging AI call is aborted and counts as a failure |
| `MOCK_AI_LATENCY_MS` | `2000` | |
| `MOCK_AI_FAILURE_RATE` | `0` | 0–1, random failures |
| `MOCK_AI_FAILURE_TRIGGER` | (off) | Demo only. Messages containing it fail. |
| `RATE_LIMIT_PER_MINUTE` | `60` | Per IP |
| `PORT` | `8080` | |

## Security

The full list, with the reasons, is in [docs/SECURITY.md](docs/SECURITY.md). In short:

- Raw PII never reaches the AI provider, the logs or the audit file in plain text.
- The sanitizer resists evasion: fullwidth and non-Latin digits, zero-width characters, bidi controls, dots/dashes/slashes between digit groups, and spaced or spelled-out emails. Its regexes are bounded and timing-tested for ReDoS.
- The audit log uses authenticated encryption, with the record id as AAD. The key comes from a Docker secret, and the service won't start without it.
- Input is validated strictly: a size limit, JSON only, unknown keys rejected, and errors that never echo submitted values.
- helmet headers, rate limiting, `no-store`, a request id on every response, and generic 500s.
- The container runs as a non-root user on a read-only filesystem, with all capabilities dropped and `no-new-privileges`. It's bound to localhost, its base image is pinned by digest, and npm is removed from the runtime image.
- CI runs lint, typecheck, tests with coverage thresholds, `pnpm audit`, a Grype image scan, gitleaks, and a smoke test against the real container.

## Development

```bash
pnpm install
AUDIT_ENCRYPTION_KEY="$(pnpm -s keygen)" MOCK_AI_FAILURE_TRIGGER='#fail' pnpm dev
pnpm check            # lint + typecheck + test + build
pnpm test:coverage    # 171 tests, over 99% lines
```

Node 24 (`.nvmrc`), pnpm 10.

## Tests

| Suite | What it proves |
|---|---|
| `src/sanitizer.test.ts` | Every PII format and separator, false positives, evasion (fullwidth, Arabic-Indic/Persian/Devanagari/Bengali digits, zero-width, bidi, spelled-out emails), card/SSN overlap regression, ReDoS timing including Unicode expansion |
| `src/circuit-breaker.test.ts` | Opens after 3 failures in a row, a success resets the count, instant rejection while open, half-open trial, single trial at a time, stale results ignored, call timeout |
| `src/crypto.test.ts` | Round trip, fresh IV, tamper detection (ciphertext, tag, AAD), wrong key |
| `src/audit-store.test.ts` | Encrypted original, 0600 permissions, one line per record, 25 concurrent writes, append-only, partial-line recovery |
| `test/secure-inquiry.test.ts` | The HTTP endpoint end to end: redaction, 2 s latency, fallback in under 150 ms without calling the AI, audit content, no PII in logs, validation, 413/415/429, generic errors |

## How AI was used

Claude (Claude Code) wrote the code under my direction. My steps:
1. Plan the architecture and the security requirements.
2. Generate each module with its tests.
3. Review the output and challenge the edge cases.
4. Run everything in Docker.

The Docker smoke test caught a bug in the AI-generated sanitizer. The card pattern absorbed the first digits of an SSN written right after it (`4111 1111 1111 1111 123-45-6789`). It's fixed now, and a regression test covers it. A `/code-review` and a `/security-review` of the merged code then found 9 more issues, all fixed with a regression test each:
- redaction bypasses (dot and Unicode-dash separators, mixed SSN separators, Arabic-Indic digits, spaced-out emails);
- a quadratic email regex that Unicode expansion made exploitable;
- validation errors that echoed unknown key names;
- an audit store that kept everything in memory;
- stale calls that could close an open circuit;
- a world-readable key file.

The prompt log is submitted separately on the challenge page.
