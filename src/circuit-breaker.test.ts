import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CallTimeoutError, CircuitBreaker, CircuitOpenError } from "./circuit-breaker.js";

const ok = () => Promise.resolve("ok");
const fail = () => Promise.reject(new Error("boom"));

function makeBreaker(overrides: Partial<ConstructorParameters<typeof CircuitBreaker>[0]> = {}) {
  let now = 0;
  const changes: string[] = [];
  const breaker = new CircuitBreaker({
    failureThreshold: 3,
    resetTimeoutMs: 30_000,
    callTimeoutMs: 5000,
    now: () => now,
    onStateChange: (from, to) => changes.push(`${from}->${to}`),
    ...overrides,
  });
  return { breaker, changes, advance: (ms: number) => (now += ms) };
}

describe("CircuitBreaker", () => {
  it("starts closed and passes results through", async () => {
    const { breaker } = makeBreaker();
    await expect(breaker.execute(ok)).resolves.toBe("ok");
    expect(breaker.state).toBe("CLOSED");
  });

  it("opens after 3 consecutive failures", async () => {
    const { breaker, changes } = makeBreaker();
    for (let i = 0; i < 2; i += 1) await expect(breaker.execute(fail)).rejects.toThrow("boom");
    expect(breaker.state).toBe("CLOSED");
    expect(breaker.consecutiveFailures).toBe(2);
    await expect(breaker.execute(fail)).rejects.toThrow("boom");
    expect(breaker.state).toBe("OPEN");
    expect(changes).toEqual(["CLOSED->OPEN"]);
  });

  it("a success resets the failure count (failures must be in a row)", async () => {
    const { breaker } = makeBreaker();
    await expect(breaker.execute(fail)).rejects.toThrow();
    await expect(breaker.execute(fail)).rejects.toThrow();
    await breaker.execute(ok);
    await expect(breaker.execute(fail)).rejects.toThrow();
    await expect(breaker.execute(fail)).rejects.toThrow();
    expect(breaker.state).toBe("CLOSED");
  });

  it("when open, rejects instantly without calling the dependency", async () => {
    const { breaker, advance } = makeBreaker();
    for (let i = 0; i < 3; i += 1) await expect(breaker.execute(fail)).rejects.toThrow();
    advance(10_000);
    const fn = vi.fn(ok);
    const error = await breaker.execute(fn).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(CircuitOpenError);
    expect((error as CircuitOpenError).retryAfterMs).toBe(20_000);
    expect(fn).not.toHaveBeenCalled();
  });

  it("after the reset timeout, a successful trial call closes the circuit", async () => {
    const { breaker, advance, changes } = makeBreaker();
    for (let i = 0; i < 3; i += 1) await expect(breaker.execute(fail)).rejects.toThrow();
    advance(30_000);
    expect(breaker.state).toBe("HALF_OPEN");
    await expect(breaker.execute(ok)).resolves.toBe("ok");
    expect(breaker.state).toBe("CLOSED");
    expect(breaker.consecutiveFailures).toBe(0);
    expect(changes).toEqual(["CLOSED->OPEN", "OPEN->HALF_OPEN", "HALF_OPEN->CLOSED"]);
  });

  it("a failed trial call opens the circuit again for a full timeout", async () => {
    const { breaker, advance } = makeBreaker();
    for (let i = 0; i < 3; i += 1) await expect(breaker.execute(fail)).rejects.toThrow();
    advance(30_000);
    await expect(breaker.execute(fail)).rejects.toThrow("boom");
    expect(breaker.state).toBe("OPEN");
    await expect(breaker.execute(ok)).rejects.toBeInstanceOf(CircuitOpenError);
  });

  it("allows only one trial call at a time while half-open", async () => {
    const { breaker, advance } = makeBreaker();
    for (let i = 0; i < 3; i += 1) await expect(breaker.execute(fail)).rejects.toThrow();
    advance(30_000);
    let release!: (v: string) => void;
    const trial = breaker.execute(() => new Promise<string>((r) => (release = r)));
    await expect(breaker.execute(ok)).rejects.toBeInstanceOf(CircuitOpenError);
    release("done");
    await expect(trial).resolves.toBe("done");
    await expect(breaker.execute(ok)).resolves.toBe("ok");
  });

  describe("stale results (code review)", () => {
    it("a slow success that started before the circuit opened does not close it", async () => {
      const { breaker } = makeBreaker();
      let releaseSlow!: (v: string) => void;
      const slow = breaker.execute(() => new Promise<string>((r) => (releaseSlow = r)));
      for (let i = 0; i < 3; i += 1) await expect(breaker.execute(fail)).rejects.toThrow();
      expect(breaker.state).toBe("OPEN");
      releaseSlow("late");
      await expect(slow).resolves.toBe("late"); // the caller still gets its answer
      expect(breaker.state).toBe("OPEN");
      await expect(breaker.execute(ok)).rejects.toBeInstanceOf(CircuitOpenError);
    });

    it("a slow failure from before the trial does not reopen a recovered circuit", async () => {
      const { breaker, advance } = makeBreaker();
      let rejectSlow!: (e: Error) => void;
      const slow = breaker.execute(() => new Promise<string>((_, r) => (rejectSlow = r)));
      for (let i = 0; i < 3; i += 1) await expect(breaker.execute(fail)).rejects.toThrow();
      advance(30_000);
      await breaker.execute(ok); // trial succeeds: CLOSED
      rejectSlow(new Error("late"));
      await expect(slow).rejects.toThrow("late");
      expect(breaker.state).toBe("CLOSED");
      expect(breaker.consecutiveFailures).toBe(0);
    });

    it("failures of calls started in the same CLOSED period still count", async () => {
      const { breaker } = makeBreaker();
      await Promise.allSettled([breaker.execute(fail), breaker.execute(fail), breaker.execute(fail)]);
      expect(breaker.state).toBe("OPEN");
    });
  });

  describe("call timeout", () => {
    beforeEach(() => {
      vi.useFakeTimers();
    });
    afterEach(() => {
      vi.useRealTimers();
    });

    it("aborts a hanging call and counts it as a failure", async () => {
      const breaker = new CircuitBreaker({ failureThreshold: 1, resetTimeoutMs: 1000, callTimeoutMs: 5000 });
      let signal: AbortSignal | undefined;
      const call = breaker.execute((s) => {
        signal = s;
        return new Promise<never>(() => undefined);
      });
      const assertion = expect(call).rejects.toBeInstanceOf(CallTimeoutError);
      await vi.advanceTimersByTimeAsync(5000);
      await assertion;
      expect(signal?.aborted).toBe(true);
      expect(breaker.state).toBe("OPEN");
    });
  });

  it.each([0, -1, 1.5])("rejects failureThreshold %s", (failureThreshold) => {
    expect(() => new CircuitBreaker({ failureThreshold, resetTimeoutMs: 1, callTimeoutMs: 1 })).toThrow();
  });
});
