# Demo video

**[guardian-gateway-demo.mp4](guardian-gateway-demo.mp4)** (46 s, 1280×720)

It shows the service running locally in Docker, in this order:

1. The current commit, then `docker compose up` with the hardened compose file. The container reports `healthy`.
2. All 171 tests pass. The container runs Node 24 as the unprivileged `node` user (uid 1000).
3. [`scripts/demo.sh`](../../scripts/demo.sh) runs against the container:
   - **Sanitization:** an email, a card and two SSNs become `<REDACTED: TYPE>`, and the answer comes back after about **2 s** (the mock AI call).
   - **Evasion:** fullwidth and Arabic-Indic digits, zero-width spaces, dot separators and a spelled-out email (`john at example dot com`) are still redacted.
   - **Validation:** an unknown field (`role`) is rejected with 400.
   - **The twist:** three failing AI calls each take about 2 s. The next request returns `Service Busy` in about **4 ms**, and `/health` reports `"circuit":"OPEN"`.
4. **Audit log:** the JSON Lines file is mode `0600`. `originalMessage` is AES-256-GCM ciphertext and `redactedMessage` is plain text. The auditor tool decrypts the original with the key.
5. The structured logs hold ids, counts and outcomes only, never message text. The log line `CLOSED → OPEN` marks the moment the breaker trips.

## How it was recorded

The session is a real terminal run of [`scripts/demo-session.sh`](../../scripts/demo-session.sh). It was captured with util-linux `script`, which saves the output bytes and their timing. It was then replayed at real speed in xterm.js and recorded with Playwright. The waits are real: the 2 s AI calls and the instant fallback are the service's actual timings. The plain-text output is in [session-transcript.txt](session-transcript.txt).

To reproduce it locally:

```bash
./scripts/init-secrets.sh && docker compose up --build -d
./scripts/demo-session.sh
```
