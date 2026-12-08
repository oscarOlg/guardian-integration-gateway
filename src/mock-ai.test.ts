import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AiProviderError, createMockAi } from "./mock-ai.js";

describe("createMockAi", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("answers after 2 seconds by default", async () => {
    const ai = createMockAi();
    let settled = false;
    const call = ai.generate("hello", new AbortController().signal).finally(() => (settled = true));
    await vi.advanceTimersByTimeAsync(1999);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await expect(call).resolves.toMatch(/^Generated Answer/);
  });

  it("fails when the message contains the failure trigger", async () => {
    const ai = createMockAi({ latencyMs: 10, failureTrigger: "#fail" });
    const call = ai.generate("please #fail", new AbortController().signal);
    const assertion = expect(call).rejects.toBeInstanceOf(AiProviderError);
    await vi.advanceTimersByTimeAsync(10);
    await assertion;
  });

  it("ignores the trigger text when no trigger is configured", async () => {
    const ai = createMockAi({ latencyMs: 10 });
    const call = ai.generate("please #fail", new AbortController().signal);
    await vi.advanceTimersByTimeAsync(10);
    await expect(call).resolves.toMatch(/Generated Answer/);
  });

  it("fails at the configured random rate", async () => {
    const ai = createMockAi({ latencyMs: 0, failureRate: 0.5, random: () => 0.4 });
    const call = ai.generate("x", new AbortController().signal);
    const assertion = expect(call).rejects.toBeInstanceOf(AiProviderError);
    await vi.advanceTimersByTimeAsync(0);
    await assertion;
  });

  it("stops waiting when the signal aborts", async () => {
    const ai = createMockAi();
    const controller = new AbortController();
    const call = ai.generate("x", controller.signal);
    controller.abort(new Error("timeout"));
    await expect(call).rejects.toThrow("timeout");
  });

  it("rejects immediately for an already-aborted signal", async () => {
    const ai = createMockAi();
    await expect(ai.generate("x", AbortSignal.abort(new Error("gone")))).rejects.toThrow("gone");
  });
});
