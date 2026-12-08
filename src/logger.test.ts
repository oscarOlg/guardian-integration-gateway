import { afterEach, describe, expect, it, vi } from "vitest";
import { consoleLogger, silentLogger } from "./logger.js";

describe("consoleLogger", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("writes one JSON line per event, info to stdout and warn/error to stderr", () => {
    const out = vi.spyOn(process.stdout, "write").mockReturnValue(true);
    const err = vi.spyOn(process.stderr, "write").mockReturnValue(true);
    consoleLogger.info("a", { n: 1 });
    consoleLogger.warn("b");
    consoleLogger.error("c", { ok: false });
    expect(JSON.parse(String(out.mock.calls[0]?.[0]))).toMatchObject({ level: "info", event: "a", n: 1 });
    expect(err.mock.calls.map((c) => (JSON.parse(String(c[0])) as { level: string }).level)).toEqual([
      "warn",
      "error",
    ]);
  });

  it("escapes newlines (no forged log lines) and caps field length", () => {
    const out = vi.spyOn(process.stdout, "write").mockReturnValue(true);
    consoleLogger.info("x", { userId: `evil\n{"level":"error"}`, long: "a".repeat(500) });
    const written = String(out.mock.calls[0]?.[0]);
    expect(written.trimEnd().split("\n")).toHaveLength(1);
    expect((JSON.parse(written) as { long: string }).long).toHaveLength(200);
  });

  it("silentLogger writes nothing", () => {
    const out = vi.spyOn(process.stdout, "write").mockReturnValue(true);
    silentLogger.info("a");
    silentLogger.warn("a");
    silentLogger.error("a");
    expect(out).not.toHaveBeenCalled();
  });
});
