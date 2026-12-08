/**
 * Simulated external AI provider. It waits `latencyMs` (2 s by default, as
 * the challenge asks), then returns a "Generated Answer" or fails.
 *
 * It only ever receives the sanitized message: raw PII never leaves the
 * gateway, even to a trusted provider.
 *
 * Failures, for the circuit-breaker demo and tests:
 * - `failureRate` (0–1): random failures.
 * - `failureTrigger`: when set, a message containing this exact text fails.
 *   Off by default; compose.yaml turns it on for the local demo only,
 *   because in a real deployment any client could use it to trip the breaker.
 */

export interface AiClient {
  generate(prompt: string, signal: AbortSignal): Promise<string>;
}

export class AiProviderError extends Error {
  override readonly name = "AiProviderError";
}

export interface MockAiOptions {
  latencyMs?: number;
  failureRate?: number;
  failureTrigger?: string | undefined;
  random?: () => number;
}

export function createMockAi(options: MockAiOptions = {}): AiClient {
  const { latencyMs = 2000, failureRate = 0, failureTrigger, random = Math.random } = options;

  return {
    async generate(prompt, signal) {
      await delay(latencyMs, signal);
      if ((failureTrigger && prompt.includes(failureTrigger)) || random() < failureRate) {
        throw new AiProviderError("Mock AI provider failed");
      }
      return `Generated Answer: thanks for your inquiry. We received ${String(prompt.length)} characters.`;
    },
  };
}

function delay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason as Error);
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    function onAbort() {
      clearTimeout(timer);
      reject(signal.reason as Error);
    }
    signal.addEventListener("abort", onAbort, { once: true });
  });
}
