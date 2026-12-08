import { readFileSync } from "node:fs";
import { z } from "zod";

/**
 * Reads and validates configuration from the environment once at startup.
 * The service refuses to start without a valid encryption key: there is no
 * insecure default.
 */

const intFrom = (fallback: number, min: number, max: number) =>
  z.coerce.number().int().min(min).max(max).default(fallback);

const envSchema = z.object({
  PORT: intFrom(8080, 1, 65535),
  HOST: z.string().min(1).default("0.0.0.0"),
  AUDIT_LOG_PATH: z.string().min(1).default("data/audit-log.jsonl"),
  AUDIT_ENCRYPTION_KEY: z.string().min(1).optional(),
  AUDIT_ENCRYPTION_KEY_FILE: z.string().min(1).optional(),
  MOCK_AI_LATENCY_MS: intFrom(2000, 0, 60_000),
  MOCK_AI_FAILURE_RATE: z.coerce.number().min(0).max(1).default(0),
  MOCK_AI_FAILURE_TRIGGER: z.string().min(1).max(100).optional(),
  CIRCUIT_FAILURE_THRESHOLD: intFrom(3, 1, 100),
  CIRCUIT_RESET_TIMEOUT_MS: intFrom(30_000, 100, 3_600_000),
  AI_CALL_TIMEOUT_MS: intFrom(5000, 100, 120_000),
  RATE_LIMIT_PER_MINUTE: intFrom(60, 1, 100_000),
});

export interface Config {
  port: number;
  host: string;
  auditLogPath: string;
  encryptionKey: string;
  mockAi: { latencyMs: number; failureRate: number; failureTrigger: string | undefined };
  circuit: { failureThreshold: number; resetTimeoutMs: number; callTimeoutMs: number };
  rateLimitPerMinute: number;
}

export function loadConfig(
  env: NodeJS.ProcessEnv = process.env,
  readFile: (path: string) => string = (path) => readFileSync(path, "utf8"),
): Config {
  const parsed = envSchema.safeParse(env);
  if (!parsed.success) {
    const fields = parsed.error.issues.map((issue) => issue.path.join(".")).join(", ");
    throw new Error(`Invalid configuration: ${fields}`);
  }
  const e = parsed.data;

  // Prefer a key file (Docker secret) over an env var: env vars leak more
  // easily (docker inspect, /proc, crash reports).
  const encryptionKey = e.AUDIT_ENCRYPTION_KEY_FILE
    ? readFile(e.AUDIT_ENCRYPTION_KEY_FILE).trim()
    : e.AUDIT_ENCRYPTION_KEY;
  if (!encryptionKey) {
    throw new Error("Set AUDIT_ENCRYPTION_KEY_FILE or AUDIT_ENCRYPTION_KEY (run `pnpm keygen`)");
  }

  return {
    port: e.PORT,
    host: e.HOST,
    auditLogPath: e.AUDIT_LOG_PATH,
    encryptionKey,
    mockAi: {
      latencyMs: e.MOCK_AI_LATENCY_MS,
      failureRate: e.MOCK_AI_FAILURE_RATE,
      failureTrigger: e.MOCK_AI_FAILURE_TRIGGER,
    },
    circuit: {
      failureThreshold: e.CIRCUIT_FAILURE_THRESHOLD,
      resetTimeoutMs: e.CIRCUIT_RESET_TIMEOUT_MS,
      callTimeoutMs: e.AI_CALL_TIMEOUT_MS,
    },
    rateLimitPerMinute: e.RATE_LIMIT_PER_MINUTE,
  };
}
