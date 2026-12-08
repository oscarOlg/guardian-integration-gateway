import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename } from "node:fs/promises";
import { dirname, join, basename } from "node:path";
import type { Encryptor, EncryptedPayload } from "./crypto.js";
import type { RedactionType } from "./sanitizer.js";

/**
 * Mock database: a JSON file holding an array of audit records.
 *
 * - The original message is stored only encrypted (AES-256-GCM, record id as AAD).
 * - The redacted message is stored in plain text.
 * - Writes are serialized through a queue and are atomic (write a temp file,
 *   fsync, rename), so concurrent requests or a crash cannot corrupt the file.
 * - Files are created with mode 0600 (owner read/write only).
 * - A file that is not valid JSON is never overwritten: the store refuses to
 *   write so no audit history is lost silently.
 */

export type AuditOutcome = "answered" | "ai_error" | "circuit_open";

export interface AuditRecord {
  id: string;
  timestamp: string;
  userId: string;
  redactedMessage: string;
  redactions: Record<RedactionType, number>;
  originalMessage: EncryptedPayload;
  outcome: AuditOutcome;
}

export interface AuditEntryInput {
  userId: string;
  originalMessage: string;
  redactedMessage: string;
  redactions: Record<RedactionType, number>;
  outcome: AuditOutcome;
}

export interface AuditLog {
  append(entry: AuditEntryInput): Promise<AuditRecord>;
}

export class JsonFileAuditStore implements AuditLog {
  #queue: Promise<unknown> = Promise.resolve();
  #records: AuditRecord[] | undefined;

  constructor(
    private readonly filePath: string,
    private readonly encryptor: Encryptor,
    private readonly now: () => Date = () => new Date(),
  ) {}

  append(entry: AuditEntryInput): Promise<AuditRecord> {
    const task = this.#queue.then(() => this.#append(entry));
    // Keep the queue alive after a failed write; the caller still sees the error.
    this.#queue = task.catch(() => undefined);
    return task;
  }

  async readAll(): Promise<AuditRecord[]> {
    await this.#queue;
    return structuredClone(await this.#load());
  }

  async #append(entry: AuditEntryInput): Promise<AuditRecord> {
    const records = await this.#load();
    const id = randomUUID();
    const record: AuditRecord = {
      id,
      timestamp: this.now().toISOString(),
      userId: entry.userId,
      redactedMessage: entry.redactedMessage,
      redactions: entry.redactions,
      originalMessage: this.encryptor.encrypt(entry.originalMessage, id),
      outcome: entry.outcome,
    };
    await this.#write([...records, record]);
    records.push(record);
    return record;
  }

  async #load(): Promise<AuditRecord[]> {
    if (this.#records) return this.#records;
    let raw: string;
    try {
      raw = await readFile(this.filePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        this.#records = [];
        return this.#records;
      }
      throw error;
    }
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      throw new Error("Audit log file is not a JSON array");
    }
    this.#records = parsed as AuditRecord[];
    return this.#records;
  }

  async #write(records: AuditRecord[]): Promise<void> {
    const dir = dirname(this.filePath);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    const tmp = join(dir, `.${basename(this.filePath)}.${randomUUID()}.tmp`);
    const handle = await open(tmp, "wx", 0o600);
    try {
      await handle.writeFile(`${JSON.stringify(records, null, 2)}\n`, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(tmp, this.filePath);
  }
}
