/**
 * Auditor tool: prints the audit log with original messages decrypted.
 * Needs the same key as the service. It prints PII: run it only where an
 * authorized person needs the original text.
 *
 *   docker compose exec gateway node dist/decrypt-audit.js
 */
import { readAuditLog } from "./audit-store.js";
import { loadConfig } from "./config.js";
import { Encryptor } from "./crypto.js";

const config = loadConfig();
const encryptor = Encryptor.fromBase64(config.encryptionKey);
const { records, invalidLines } = await readAuditLog(config.auditLogPath);

for (const record of records) {
  let original: string;
  try {
    original = encryptor.decrypt(record.originalMessage, record.id);
  } catch {
    original = "<cannot decrypt: wrong key or tampered record>";
  }
  process.stdout.write(
    `${JSON.stringify({ id: record.id, timestamp: record.timestamp, userId: record.userId, outcome: record.outcome, redacted: record.redactedMessage, original }, null, 2)}\n`,
  );
}
if (invalidLines.length > 0) {
  process.stderr.write(`Skipped invalid lines: ${invalidLines.join(", ")}\n`);
}
