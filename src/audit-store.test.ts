import { randomBytes } from "node:crypto";
import { appendFile, mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type AuditEntryInput, type AuditRecord, JsonLinesAuditStore, readAuditLog } from "./audit-store.js";
import { Encryptor } from "./crypto.js";

const entry = (overrides: Partial<AuditEntryInput> = {}): AuditEntryInput => ({
  userId: "user-1",
  originalMessage: "my ssn is 123-45-6789",
  redactedMessage: "my ssn is <REDACTED: SSN>",
  redactions: { EMAIL: 0, CREDIT_CARD: 0, SSN: 1 },
  outcome: "answered",
  ...overrides,
});

const lines = async (file: string) =>
  (await readFile(file, "utf8")).trim().split("\n").map((line) => JSON.parse(line) as AuditRecord);

describe("JsonLinesAuditStore", () => {
  let dir: string;
  let file: string;
  let encryptor: Encryptor;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "audit-"));
    file = join(dir, "nested", "audit-log.jsonl");
    encryptor = new Encryptor(randomBytes(32));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("writes the original encrypted and the redacted message in plain text", async () => {
    const store = new JsonLinesAuditStore(file, encryptor, () => new Date("2026-12-08T12:00:00Z"));
    const record = await store.append(entry());

    const raw = await readFile(file, "utf8");
    expect(raw).not.toContain("123-45-6789");
    expect(raw).toContain("my ssn is <REDACTED: SSN>");

    const [stored] = await lines(file);
    expect(stored).toMatchObject({
      id: record.id,
      timestamp: "2026-12-08T12:00:00.000Z",
      userId: "user-1",
      outcome: "answered",
      redactions: { SSN: 1 },
    });
    expect(encryptor.decrypt(stored!.originalMessage, stored!.id)).toBe("my ssn is 123-45-6789");
  });

  it("creates the file with owner-only permissions", async () => {
    await new JsonLinesAuditStore(file, encryptor).append(entry());
    expect((await stat(file)).mode & 0o777).toBe(0o600);
  });

  it("writes one line per record, even when the message contains newlines", async () => {
    const store = new JsonLinesAuditStore(file, encryptor);
    await store.append(entry({ redactedMessage: "line 1\nline 2\r\n{\"fake\":true}" }));
    const records = await lines(file);
    expect(records).toHaveLength(1);
    expect(records[0]?.redactedMessage).toBe("line 1\nline 2\r\n{\"fake\":true}");
  });

  it("keeps every record when many requests write at the same time", async () => {
    const store = new JsonLinesAuditStore(file, encryptor);
    await Promise.all(Array.from({ length: 25 }, (_, i) => store.append(entry({ userId: `u${i}` }))));
    const records = await lines(file);
    expect(records).toHaveLength(25);
    expect(new Set(records.map((r) => r.userId)).size).toBe(25);
  });

  it("appends to a log written by a previous run without reading or rewriting it", async () => {
    await new JsonLinesAuditStore(file, encryptor).append(entry({ userId: "first" }));
    const before = await readFile(file, "utf8");
    await new JsonLinesAuditStore(file, encryptor).append(entry({ userId: "second" }));
    const after = await readFile(file, "utf8");
    expect(after.startsWith(before)).toBe(true);
    expect((await lines(file)).map((r) => r.userId)).toEqual(["first", "second"]);
  });

  it("surfaces write errors and keeps accepting later appends", async () => {
    // A directory where the file should be: open() fails with EISDIR.
    const broken = new JsonLinesAuditStore(dir, encryptor);
    await expect(broken.append(entry())).rejects.toThrow();
    await expect(broken.append(entry())).rejects.toThrow();
  });
});

describe("readAuditLog", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "audit-read-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("reads records and reports invalid lines (e.g. a partial line after a crash)", async () => {
    const file = join(dir, "log.jsonl");
    const store = new JsonLinesAuditStore(file, new Encryptor(randomBytes(32)));
    await store.append(entry({ userId: "a" }));
    await appendFile(file, '{"id":"partial');
    await appendFile(file, "\n\n");
    const result = await readAuditLog(file);
    expect(result.records.map((r) => r.userId)).toEqual(["a"]);
    expect(result.invalidLines).toEqual([2]);
  });

  it("fails clearly when the file does not exist", async () => {
    await expect(readAuditLog(join(dir, "missing.jsonl"))).rejects.toThrow(/ENOENT/);
  });
});

