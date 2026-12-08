import { randomUUID } from "node:crypto";
import { mkdir, open, readFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { Encryptor, EncryptedPayload } from "./crypto.js";
import type { RedactionType } from "./sanitizer.js";

/**
 * Mock database: an append-only JSON Lines file (one JSON audit record per
 * line, `.jsonl`).
 *
 * - The original message is stored only encrypted (AES-256-GCM, record id as AAD).
 * - The redacted message is stored in plain text.
 * - Each append writes one line and fsyncs it. Existing records are never
 *   read, rewritten or kept in memory, so memory use and write cost stay
 *   constant however large the log grows, and old records cannot be lost
 *   by a rewrite.
 * - Appends are serialized through a queue so lines never interleave.
 * - The file is created with mode 0600 (owner read/write only), its
 *   directory with 0700.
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

export class JsonLinesAuditStore implements AuditLog {
  #queue: Promise<unknown> = Promise.resolve();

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

  async #append(entry: AuditEntryInput): Promise<AuditRecord> {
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
    await mkdir(dirname(this.filePath), { recursive: true, mode: 0o700 });
    const handle = await open(this.filePath, "a", 0o600);
    try {
      // JSON.stringify escapes newlines inside strings, so a record is always one line.
      await handle.appendFile(`${JSON.stringify(record)}\n`, "utf8");
      await handle.sync();
    } finally {
      await handle.close();
    }
    return record;
  }
}

/**
 * Reads a JSON Lines audit log. A line that is not valid JSON (for example a
 * partial last line after a crash) is reported by line number and skipped.
 */
export async function readAuditLog(
  filePath: string,
): Promise<{ records: AuditRecord[]; invalidLines: number[] }> {
  const raw = await readFile(filePath, "utf8");
  const records: AuditRecord[] = [];
  const invalidLines: number[] = [];
  raw.split("\n").forEach((line, index) => {
    if (line.trim() === "") return;
    try {
      records.push(JSON.parse(line) as AuditRecord);
    } catch {
      invalidLines.push(index + 1);
    }
  });
  return { records, invalidLines };
}
