import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createApp, FALLBACK_MESSAGE, MAX_MESSAGE_LENGTH } from "../src/app.js";
import { type AuditEntryInput, type AuditLog, type AuditRecord, JsonLinesAuditStore } from "../src/audit-store.js";
import { CircuitBreaker } from "../src/circuit-breaker.js";
import { Encryptor } from "../src/crypto.js";
import type { Logger } from "../src/logger.js";
import { type AiClient, createMockAi } from "../src/mock-ai.js";

const PII_MESSAGE =
  "Hi, I'm jane.doe@example.com. Card 4111 1111 1111 1111, SSN 123-45-6789. Can you help?";

class MemoryAudit implements AuditLog {
  entries: AuditEntryInput[] = [];
  append(entry: AuditEntryInput): Promise<AuditRecord> {
    this.entries.push(entry);
    return Promise.resolve({} as AuditRecord);
  }
}

function captureLogger() {
  const lines: string[] = [];
  const push = (event: string, fields?: object) => lines.push(JSON.stringify({ event, ...fields }));
  const logger: Logger = { info: push, warn: push, error: push };
  return { logger, lines };
}

function setup(options: { ai?: AiClient; audit?: AuditLog; latencyMs?: number; rateLimitPerMinute?: number } = {}) {
  const prompts: string[] = [];
  const inner = options.ai ?? createMockAi({ latencyMs: options.latencyMs ?? 20, failureTrigger: "#fail" });
  const ai: AiClient = {
    generate: (prompt, signal) => {
      prompts.push(prompt);
      return inner.generate(prompt, signal);
    },
  };
  const breaker = new CircuitBreaker({ failureThreshold: 3, resetTimeoutMs: 30_000, callTimeoutMs: 5000 });
  const audit = options.audit ?? new MemoryAudit();
  const { logger, lines } = captureLogger();
  const app = createApp({
    ai,
    breaker,
    audit,
    logger,
    ...(options.rateLimitPerMinute ? { rateLimitPerMinute: options.rateLimitPerMinute } : {}),
  });
  return { app, breaker, audit, prompts, lines };
}

const send = (app: ReturnType<typeof setup>["app"], body: unknown) =>
  request(app).post("/secure-inquiry").set("Content-Type", "application/json").send(JSON.stringify(body));

describe("POST /secure-inquiry: happy path", () => {
  it("redacts PII, answers, and only sends the sanitized text to the AI", async () => {
    const { app, prompts } = setup();
    const res = await send(app, { userId: "user-42", message: PII_MESSAGE });

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      status: "ok",
      sanitizedMessage:
        "Hi, I'm <REDACTED: EMAIL>. Card <REDACTED: CREDIT_CARD>, SSN <REDACTED: SSN>. Can you help?",
      redactions: { EMAIL: 1, CREDIT_CARD: 1, SSN: 1 },
    });
    expect(res.body.answer).toMatch(/^Generated Answer/);
    expect(res.headers["x-request-id"]).toBe(res.body.requestId);
    expect(prompts).toEqual([res.body.sanitizedMessage]);
    expect(JSON.stringify(res.body)).not.toMatch(/jane\.doe|4111|6789/);
  });

  it("waits for the 2-second mock AI call with the default latency", async () => {
    const { app } = setup({ ai: createMockAi() });
    const start = Date.now();
    const res = await send(app, { userId: "u1", message: "hello" });
    expect(res.status).toBe(200);
    expect(Date.now() - start).toBeGreaterThanOrEqual(1950);
  }, 10_000);

  it("writes an audit entry with the original and redacted message", async () => {
    const audit = new MemoryAudit();
    const { app } = setup({ audit });
    await send(app, { userId: "user-42", message: PII_MESSAGE });
    expect(audit.entries).toEqual([
      expect.objectContaining({
        userId: "user-42",
        originalMessage: PII_MESSAGE,
        redactedMessage: expect.stringContaining("<REDACTED: SSN>") as string,
        outcome: "answered",
      }),
    ]);
  });

  it("never writes message content to the logs", async () => {
    const { app, lines } = setup();
    await send(app, { userId: "user-42", message: PII_MESSAGE });
    const logs = lines.join("\n");
    expect(logs).toContain('"outcome":"answered"');
    expect(logs).not.toMatch(/jane|4111|6789|REDACTED|Can you help/);
  });

  it("sets security headers", async () => {
    const { app } = setup();
    const res = await send(app, { userId: "u1", message: "hi" });
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["content-security-policy"]).toContain("default-src 'none'");
    expect(res.headers["cache-control"]).toBe("no-store");
  });
});

describe("POST /secure-inquiry: end to end with the JSON file database", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "gateway-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("stores the original only encrypted, and it decrypts to the exact input", async () => {
    const encryptor = new Encryptor(randomBytes(32));
    const file = join(dir, "audit-log.jsonl");
    const { app } = setup({ audit: new JsonLinesAuditStore(file, encryptor) });

    await send(app, { userId: "user-42", message: PII_MESSAGE });

    const raw = await readFile(file, "utf8");
    expect(raw).not.toMatch(/jane\.doe|4111 1111|123-45-6789/);
    const [record] = raw.trim().split("\n").map((line) => JSON.parse(line) as AuditRecord);
    expect(record?.redactedMessage).toContain("<REDACTED: CREDIT_CARD>");
    expect(encryptor.decrypt(record!.originalMessage, record!.id)).toBe(PII_MESSAGE);
  });
});

describe("The twist: circuit breaker", () => {
  it("returns Service Busy after 3 failures in a row, instantly and without calling the AI", async () => {
    const audit = new MemoryAudit();
    const { app, breaker, prompts } = setup({ latencyMs: 300, audit });

    for (let i = 0; i < 3; i += 1) {
      const res = await send(app, { userId: "u1", message: `#fail attempt ${i}` });
      expect(res.status).toBe(503);
      expect(res.body).toMatchObject({ status: "fallback", message: FALLBACK_MESSAGE });
      expect(res.headers["retry-after"]).toBeUndefined();
    }
    expect(breaker.state).toBe("OPEN");

    const start = Date.now();
    const res = await send(app, { userId: "u1", message: "a perfectly good question" });
    const elapsed = Date.now() - start;

    expect(res.status).toBe(503);
    expect(res.body).toMatchObject({ status: "fallback", message: "Service Busy" });
    expect(Number(res.headers["retry-after"])).toBeGreaterThan(0);
    expect(elapsed).toBeLessThan(150); // the AI call would take 300 ms (2 s in production)
    expect(prompts).toHaveLength(3); // the 4th request never reached the AI
    expect(audit.entries.map((e) => e.outcome)).toEqual(["ai_error", "ai_error", "ai_error", "circuit_open"]);
  });

  it("a success in between resets the count", async () => {
    const { app, breaker } = setup();
    await send(app, { userId: "u1", message: "#fail" });
    await send(app, { userId: "u1", message: "#fail" });
    expect((await send(app, { userId: "u1", message: "ok" })).status).toBe(200);
    await send(app, { userId: "u1", message: "#fail" });
    await send(app, { userId: "u1", message: "#fail" });
    expect(breaker.state).toBe("CLOSED");
  });

  it("reports the circuit state on /health", async () => {
    const { app } = setup();
    expect((await request(app).get("/health")).body).toEqual({ status: "ok", circuit: "CLOSED" });
    for (let i = 0; i < 3; i += 1) await send(app, { userId: "u1", message: "#fail" });
    expect((await request(app).get("/health")).body).toEqual({ status: "ok", circuit: "OPEN" });
  });
});

describe("POST /secure-inquiry: input validation", () => {
  it.each([
    ["missing userId", { message: "hi" }],
    ["missing message", { userId: "u1" }],
    ["empty message", { userId: "u1", message: "   " }],
    ["non-string message", { userId: "u1", message: 42 }],
    ["userId with spaces", { userId: "jane doe", message: "hi" }],
    ["email as userId (would be stored in plain text)", { userId: "jane@example.com", message: "hi" }],
    ["userId too long", { userId: "a".repeat(65), message: "hi" }],
    ["message too long", { userId: "u1", message: "a".repeat(MAX_MESSAGE_LENGTH + 1) }],
    ["unknown field", { userId: "u1", message: "hi", role: "admin" }],
    ["array body", [{ userId: "u1", message: "hi" }]],
  ])("rejects %s with 400", async (_name, body) => {
    const { app, prompts } = setup();
    const res = await send(app, body);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("Invalid request body");
    expect(prompts).toHaveLength(0);
  });

  it("does not echo submitted values in validation errors", async () => {
    const { app } = setup();
    const res = await send(app, { userId: "123-45-6789 jane@example.com", message: "hi" });
    expect(res.status).toBe(400);
    expect(JSON.stringify(res.body)).not.toMatch(/6789|jane/);
  });

  it("does not echo unknown key names, which can themselves be PII (code review)", async () => {
    const { app } = setup();
    const res = await send(app, { userId: "u1", message: "hi", "jane@example.com": 1, "123-45-6789": 2 });
    expect(res.status).toBe(400);
    expect(res.body.details).toEqual([{ field: "", message: "Unknown fields are not allowed" }]);
    expect(JSON.stringify(res.body)).not.toMatch(/jane|6789/);
  });

  it("does not echo the value for wrong types", async () => {
    const { app } = setup();
    const res = await send(app, { userId: 123456789, message: "hi" });
    expect(res.status).toBe(400);
    expect(res.body.details).toEqual([{ field: "userId", message: "Wrong type or missing" }]);
  });

  it("applies the length limit after Unicode normalization (code review: ReDoS)", async () => {
    const { app, prompts } = setup();
    // 1500 characters, but NFKC turns each "㍿" into 4 letters: 6000 > 4000.
    const res = await send(app, { userId: "u1", message: "㍿".repeat(1500) });
    expect(res.status).toBe(400);
    expect(res.body.details[0].message).toMatch(/after Unicode normalization/);
    expect(prompts).toHaveLength(0);
  });

  it("accepts text that stays within the limit after normalization", async () => {
    const { app } = setup();
    expect((await send(app, { userId: "u1", message: "㍿".repeat(1000) })).status).toBe(200);
  });

  it("redacts the new evasion forms end to end (code and security review)", async () => {
    const { app, prompts } = setup();
    const res = await send(app, {
      userId: "u1",
      message: "card 4111.1111.1111.1111, ssn ١٢٣-٤٥-٦٧٨٩, alt 123-45 6789, mail john at example dot com",
    });
    expect(res.status).toBe(200);
    expect(res.body.redactions).toEqual({ EMAIL: 1, CREDIT_CARD: 1, SSN: 2 });
    expect(prompts[0]).not.toMatch(/4111|6789|john|١٢٣/);
  });

  it("ignores __proto__ keys (no prototype pollution)", async () => {
    const { app } = setup();
    const res = await request(app)
      .post("/secure-inquiry")
      .set("Content-Type", "application/json")
      .send('{"userId":"u1","message":"hi","__proto__":{"polluted":true}}');
    expect(res.status).toBe(400);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("rejects a top-level JSON primitive (strict JSON parsing)", async () => {
    const { app } = setup();
    const res = await send(app, null);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("Malformed JSON");
  });

  it("rejects malformed JSON with 400", async () => {
    const { app } = setup();
    const res = await request(app).post("/secure-inquiry").set("Content-Type", "application/json").send("{bad");
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("Malformed JSON");
  });

  it("rejects a non-JSON content type with 415", async () => {
    const { app } = setup();
    const res = await request(app).post("/secure-inquiry").set("Content-Type", "text/plain").send("userId=u1");
    expect(res.status).toBe(415);
  });

  it("rejects bodies over 16 KB with 413", async () => {
    const { app } = setup();
    const res = await send(app, { userId: "u1", message: "a".repeat(20_000) });
    expect(res.status).toBe(413);
    expect(res.body.error).toBe("Request body too large");
  });

  it("rate-limits a client", async () => {
    const { app } = setup({ rateLimitPerMinute: 2 });
    expect((await send(app, { userId: "u1", message: "1" })).status).toBe(200);
    expect((await send(app, { userId: "u1", message: "2" })).status).toBe(200);
    const res = await send(app, { userId: "u1", message: "3" });
    expect(res.status).toBe(429);
    expect(res.headers.ratelimit).toBeDefined();
  });
});

describe("errors", () => {
  it("returns a generic 500 when the audit log cannot be written, without leaking details", async () => {
    const failing: AuditLog = { append: () => Promise.reject(new Error("EACCES: /secret/path/audit.json")) };
    const { app, lines } = setup({ audit: failing });
    const res = await send(app, { userId: "u1", message: "hi" });
    expect(res.status).toBe(500);
    expect(res.body).toEqual({ requestId: res.body.requestId as string, error: "Internal server error" });
    expect(lines.join("\n")).not.toContain("/secret/path");
  });

  it("logs a non-Error throw by type only", async () => {
    // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
    const failing: AuditLog = { append: () => Promise.reject("raw string") };
    const { app, lines } = setup({ audit: failing });
    expect((await send(app, { userId: "u1", message: "hi" })).status).toBe(500);
    expect(lines.join("\n")).toContain('"errorName":"string"');
  });

  it("returns JSON 404 for unknown routes", async () => {
    const { app } = setup();
    const res = await request(app).get("/admin");
    expect(res.status).toBe(404);
    expect(res.body.error).toBe("Not found");
  });

  it("only accepts POST on /secure-inquiry", async () => {
    const { app } = setup();
    expect((await request(app).get("/secure-inquiry")).status).toBe(404);
  });
});
