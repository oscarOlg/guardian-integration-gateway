import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { loadConfig } from "./config.js";

const KEY = "a".repeat(44); // shape only; tests never use it to encrypt

describe("loadConfig", () => {
  it("applies secure defaults", () => {
    const config = loadConfig({ AUDIT_ENCRYPTION_KEY: KEY });
    expect(config).toMatchObject({
      port: 8080,
      auditLogPath: "data/audit-log.jsonl",
      encryptionKey: KEY,
      mockAi: { latencyMs: 2000, failureRate: 0, failureTrigger: undefined },
      circuit: { failureThreshold: 3, resetTimeoutMs: 30_000, callTimeoutMs: 5000 },
      rateLimitPerMinute: 60,
    });
  });

  it("prefers the key file (Docker secret) and trims it", () => {
    const config = loadConfig(
      { AUDIT_ENCRYPTION_KEY_FILE: "/run/secrets/key", AUDIT_ENCRYPTION_KEY: "ignored" },
      (path) => (path === "/run/secrets/key" ? `${KEY}\n` : ""),
    );
    expect(config.encryptionKey).toBe(KEY);
  });

  it("reads the key file from disk by default", () => {
    const dir = mkdtempSync(join(tmpdir(), "cfg-"));
    try {
      writeFileSync(join(dir, "key"), KEY);
      expect(loadConfig({ AUDIT_ENCRYPTION_KEY_FILE: join(dir, "key") }).encryptionKey).toBe(KEY);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses to start without a key", () => {
    expect(() => loadConfig({})).toThrow(/AUDIT_ENCRYPTION_KEY/);
  });

  it("refuses an empty key file", () => {
    expect(() => loadConfig({ AUDIT_ENCRYPTION_KEY_FILE: "/k" }, () => "  \n")).toThrow(/AUDIT_ENCRYPTION_KEY/);
  });

  it("names invalid settings without echoing their values", () => {
    expect(() =>
      loadConfig({ AUDIT_ENCRYPTION_KEY: KEY, PORT: "99999", MOCK_AI_FAILURE_RATE: "secret-ish" }),
    ).toThrow(/^Invalid configuration: PORT, MOCK_AI_FAILURE_RATE$/);
  });

  it("parses numeric overrides", () => {
    const config = loadConfig({
      AUDIT_ENCRYPTION_KEY: KEY,
      CIRCUIT_FAILURE_THRESHOLD: "5",
      MOCK_AI_FAILURE_TRIGGER: "#fail",
    });
    expect(config.circuit.failureThreshold).toBe(5);
    expect(config.mockAi.failureTrigger).toBe("#fail");
  });
});
