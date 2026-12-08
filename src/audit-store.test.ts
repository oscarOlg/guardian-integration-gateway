import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { type AuditEntryInput, JsonFileAuditStore } from "./audit-store.js";
import { Encryptor } from "./crypto.js";

const entry = (overrides: Partial<AuditEntryInput> = {}): AuditEntryInput => ({
  userId: "user-1",
  originalMessage: "my ssn is 123-45-6789",
  redactedMessage: "my ssn is <REDACTED: SSN>",
  redactions: { EMAIL: 0, CREDIT_CARD: 0, SSN: 1 },
  outcome: "answered",
  ...overrides,
});

describe("JsonFileAuditStore", () => {
  let dir: string;
  let file: string;
  let encryptor: Encryptor;

  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "audit-"));
    file = join(dir, "nested", "audit-log.json");
    encryptor = new Encryptor(randomBytes(32));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("writes the original encrypted and the redacted message in plain text", async () => {
    const store = new JsonFileAuditStore(file, encryptor, () => new Date("2026-12-08T12:00:00Z"));
    const record = await store.append(entry());

    const raw = await readFile(file, "utf8");
    expect(raw).not.toContain("123-45-6789");
    expect(raw).toContain("my ssn is <REDACTED: SSN>");

    const [stored] = JSON.parse(raw) as (typeof record)[];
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
    await new JsonFileAuditStore(file, encryptor).append(entry());
    expect((await stat(file)).mode & 0o777).toBe(0o600);
  });

  it("keeps every record when many requests write at the same time", async () => {
    const store = new JsonFileAuditStore(file, encryptor);
    await Promise.all(Array.from({ length: 25 }, (_, i) => store.append(entry({ userId: `u${i}` }))));
    const records = JSON.parse(await readFile(file, "utf8")) as unknown[];
    expect(records).toHaveLength(25);
    expect(await store.readAll()).toHaveLength(25);
    // No temp files left behind by the atomic writes.
    expect((await readdir(join(dir, "nested"))).filter((f) => f.endsWith(".tmp"))).toEqual([]);
  });

  it("appends to an existing log written by a previous run", async () => {
    await new JsonFileAuditStore(file, encryptor).append(entry({ userId: "first" }));
    await new JsonFileAuditStore(file, encryptor).append(entry({ userId: "second" }));
    const records = JSON.parse(await readFile(file, "utf8")) as { userId: string }[];
    expect(records.map((r) => r.userId)).toEqual(["first", "second"]);
  });

  it("refuses to overwrite a corrupted log and keeps working queue-wise", async () => {
    await writeFile(join(dir, "bad.json"), "{ not json");
    const store = new JsonFileAuditStore(join(dir, "bad.json"), encryptor);
    await expect(store.append(entry())).rejects.toThrow();
    await expect(store.append(entry())).rejects.toThrow();
    expect(await readFile(join(dir, "bad.json"), "utf8")).toBe("{ not json");
  });

  it("refuses a log that is valid JSON but not an array", async () => {
    await writeFile(join(dir, "obj.json"), "{}");
    await expect(new JsonFileAuditStore(join(dir, "obj.json"), encryptor).append(entry())).rejects.toThrow(
      /not a JSON array/,
    );
  });

  it("surfaces read errors other than a missing file", async () => {
    // A directory where the file should be: readFile fails with EISDIR.
    await expect(new JsonFileAuditStore(dir, encryptor).append(entry())).rejects.toThrow();
  });
});
