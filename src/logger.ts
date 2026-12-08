/**
 * Minimal structured logger (one JSON object per line on stdout/stderr).
 *
 * Rule: never pass a message body, original or redacted, to the logger.
 * Logs hold ids, counts and outcomes only. Values are length-capped and
 * control characters are escaped by JSON.stringify, so a client cannot
 * forge log lines.
 */

export type LogFields = Record<string, string | number | boolean | undefined>;

export interface Logger {
  info(event: string, fields?: LogFields): void;
  warn(event: string, fields?: LogFields): void;
  error(event: string, fields?: LogFields): void;
}

const MAX_FIELD_LENGTH = 200;

function line(level: string, event: string, fields: LogFields = {}): string {
  const safe: LogFields = {};
  for (const [key, value] of Object.entries(fields)) {
    safe[key] = typeof value === "string" ? value.slice(0, MAX_FIELD_LENGTH) : value;
  }
  return `${JSON.stringify({ time: new Date().toISOString(), level, event, ...safe })}\n`;
}

export const consoleLogger: Logger = {
  info: (event, fields) => process.stdout.write(line("info", event, fields)),
  warn: (event, fields) => process.stderr.write(line("warn", event, fields)),
  error: (event, fields) => process.stderr.write(line("error", event, fields)),
};

export const silentLogger: Logger = {
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
};
