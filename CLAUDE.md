# Guardian Integration Gateway

Secure middleware (Node 24, Express 5, TypeScript, pnpm). `POST /secure-inquiry`: sanitize PII → mock AI call (2 s) through a circuit breaker → audit log (original encrypted, redacted in plain text).

## Commands
| Task | Command |
|---|---|
| Install | `pnpm install` |
| Dev server | `AUDIT_ENCRYPTION_KEY="$(pnpm -s keygen)" MOCK_AI_FAILURE_TRIGGER='#fail' pnpm dev` |
| Everything CI runs | `pnpm check` (lint, typecheck, test, build) |
| Coverage | `pnpm test:coverage` (thresholds in `vitest.config.ts`) |
| Docker | `./scripts/init-secrets.sh && docker compose up --build -d`, then `./scripts/demo.sh` |

## Rules
- Never log, return or store message text in plain text except the **sanitized** version. Tests assert this.
- The AI client only ever receives the sanitized message.
- No default or hard-coded keys. Tests generate keys at runtime with `randomBytes`.
- Validation errors never echo submitted values.
- New regexes in `src/sanitizer.ts` need a ReDoS timing test and a false-positive test.
- Any security-relevant change updates `docs/SECURITY.md`.
- Conventional Commits (`feat:`, `fix:`, `test:`, `docs:`, `ci:`).
