import { createApp } from "./app.js";
import { JsonLinesAuditStore } from "./audit-store.js";
import { CircuitBreaker } from "./circuit-breaker.js";
import { loadConfig } from "./config.js";
import { Encryptor } from "./crypto.js";
import { consoleLogger as logger } from "./logger.js";
import { createMockAi } from "./mock-ai.js";

let config;
try {
  config = loadConfig();
} catch (error) {
  logger.error("startup_failed", { reason: error instanceof Error ? error.message : "unknown" });
  process.exit(1);
}

const encryptor = Encryptor.fromBase64(config.encryptionKey);
const breaker = new CircuitBreaker({
  ...config.circuit,
  onStateChange: (from, to) => {
    logger.warn("circuit_state_change", { from, to });
  },
});
const app = createApp({
  ai: createMockAi(config.mockAi),
  breaker,
  audit: new JsonLinesAuditStore(config.auditLogPath, encryptor),
  logger,
  rateLimitPerMinute: config.rateLimitPerMinute,
});

const server = app.listen(config.port, config.host, () => {
  logger.info("listening", {
    port: config.port,
    failureThreshold: config.circuit.failureThreshold,
    failureTriggerEnabled: config.mockAi.failureTrigger !== undefined,
  });
});
server.requestTimeout = 30_000;
server.headersTimeout = 10_000;

function shutdown(signal: string) {
  logger.info("shutdown", { signal });
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", () => { shutdown("SIGTERM"); });
process.on("SIGINT", () => { shutdown("SIGINT"); });
