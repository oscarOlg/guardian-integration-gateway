/**
 * Circuit breaker around an unreliable dependency (the AI provider).
 *
 * CLOSED     Calls go through. Each failure increments a counter; any success
 *            resets it. When `failureThreshold` failures happen in a row, the
 *            breaker trips to OPEN.
 * OPEN       Calls are rejected immediately with CircuitOpenError, without
 *            touching the dependency, so clients get a fast fallback instead
 *            of waiting for a call that is likely to fail.
 * HALF_OPEN  After `resetTimeoutMs`, one trial call is allowed. Success closes
 *            the circuit; failure opens it again. Other calls arriving while
 *            the trial runs are rejected immediately.
 *
 * A call that does not settle within `callTimeoutMs` is aborted and counts as
 * a failure, so a hanging dependency cannot hold requests open forever.
 *
 * Stale results: every state change starts a new "generation". A call only
 * affects the breaker if it settles in the generation it started in, so a
 * slow call that started before the circuit opened cannot close it again,
 * and a slow failure cannot reopen a circuit whose trial call succeeded.
 */

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";

export interface CircuitBreakerOptions {
  failureThreshold: number;
  resetTimeoutMs: number;
  callTimeoutMs: number;
  now?: () => number;
  onStateChange?: (from: CircuitState, to: CircuitState) => void;
}

export class CircuitOpenError extends Error {
  override readonly name = "CircuitOpenError";
  constructor(readonly retryAfterMs: number) {
    super("Circuit is open");
  }
}

export class CallTimeoutError extends Error {
  override readonly name = "CallTimeoutError";
  constructor(timeoutMs: number) {
    super(`Call timed out after ${timeoutMs} ms`);
  }
}

export class CircuitBreaker {
  #state: CircuitState = "CLOSED";
  #consecutiveFailures = 0;
  #openedAt = 0;
  #trialInFlight = false;
  #generation = 0;
  readonly #options: Required<Omit<CircuitBreakerOptions, "onStateChange">> &
    Pick<CircuitBreakerOptions, "onStateChange">;

  constructor(options: CircuitBreakerOptions) {
    if (!Number.isInteger(options.failureThreshold) || options.failureThreshold < 1) {
      throw new Error("failureThreshold must be a positive integer");
    }
    this.#options = { now: Date.now, ...options };
  }

  get state(): CircuitState {
    // Report HALF_OPEN once the cool-down has passed, even before a call.
    if (this.#state === "OPEN" && this.#coolDownElapsed()) return "HALF_OPEN";
    return this.#state;
  }

  get consecutiveFailures(): number {
    return this.#consecutiveFailures;
  }

  async execute<T>(fn: (signal: AbortSignal) => Promise<T>): Promise<T> {
    this.#beforeCall();
    const generation = this.#generation;
    const isTrial = this.#state === "HALF_OPEN";
    if (isTrial) this.#trialInFlight = true;

    try {
      const result = await this.#withTimeout(fn);
      this.#onSuccess(generation);
      return result;
    } catch (error) {
      this.#onFailure(generation);
      throw error;
    } finally {
      if (isTrial) this.#trialInFlight = false;
    }
  }

  #beforeCall(): void {
    if (this.#state === "OPEN") {
      if (!this.#coolDownElapsed()) {
        throw new CircuitOpenError(this.#retryAfterMs());
      }
      this.#transition("HALF_OPEN");
    }
    if (this.#state === "HALF_OPEN" && this.#trialInFlight) {
      throw new CircuitOpenError(this.#options.resetTimeoutMs);
    }
  }

  #onSuccess(generation: number): void {
    if (generation !== this.#generation) return; // stale result
    this.#consecutiveFailures = 0;
    if (this.#state !== "CLOSED") this.#transition("CLOSED");
  }

  #onFailure(generation: number): void {
    if (generation !== this.#generation) return; // stale result
    this.#consecutiveFailures += 1;
    if (
      this.#state === "HALF_OPEN" ||
      (this.#state === "CLOSED" && this.#consecutiveFailures >= this.#options.failureThreshold)
    ) {
      this.#openedAt = this.#options.now();
      this.#transition("OPEN");
    }
  }

  async #withTimeout<T>(fn: (signal: AbortSignal) => Promise<T>): Promise<T> {
    const controller = new AbortController();
    const { callTimeoutMs } = this.#options;
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const error = new CallTimeoutError(callTimeoutMs);
        controller.abort(error);
        reject(error);
      }, callTimeoutMs);
    });
    try {
      return await Promise.race([fn(controller.signal), timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  #coolDownElapsed(): boolean {
    return this.#options.now() - this.#openedAt >= this.#options.resetTimeoutMs;
  }

  #retryAfterMs(): number {
    return Math.max(0, this.#openedAt + this.#options.resetTimeoutMs - this.#options.now());
  }

  #transition(to: CircuitState): void {
    const from = this.#state;
    this.#state = to;
    this.#generation += 1;
    this.#options.onStateChange?.(from, to);
  }
}
