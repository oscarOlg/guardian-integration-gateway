import { randomUUID } from "node:crypto";
import express, { type ErrorRequestHandler, type Express } from "express";
import { rateLimit } from "express-rate-limit";
import helmet from "helmet";
import { z } from "zod";
import type { AuditLog, AuditOutcome } from "./audit-store.js";
import { CircuitOpenError, type CircuitBreaker } from "./circuit-breaker.js";
import type { Logger } from "./logger.js";
import type { AiClient } from "./mock-ai.js";
import { normalize, sanitize } from "./sanitizer.js";

export const FALLBACK_MESSAGE = "Service Busy";
export const MAX_MESSAGE_LENGTH = 4000;

export interface AppDeps {
  ai: AiClient;
  breaker: CircuitBreaker;
  audit: AuditLog;
  logger: Logger;
  rateLimitPerMinute?: number;
}

// userId is stored in plain text in the audit log, so it must be an opaque
// identifier, not an email or a name. Unknown keys are rejected.
const inquirySchema = z.strictObject({
  userId: z
    .string()
    .regex(/^[A-Za-z0-9_-]{1,64}$/, "userId must be 1-64 letters, digits, '_' or '-'"),
  message: z
    .string()
    .trim()
    .min(1, "message is required")
    .max(MAX_MESSAGE_LENGTH, `message must be at most ${MAX_MESSAGE_LENGTH} characters`)
    // Unicode normalization can make text several times longer (one "㍿"
    // becomes 4 letters), so the limit also applies to what the sanitizer scans.
    .refine((message) => normalize(message).length <= MAX_MESSAGE_LENGTH, {
      error: `message must be at most ${MAX_MESSAGE_LENGTH} characters after Unicode normalization`,
    }),
});

/**
 * Error messages for a 400 response. Zod's default messages can quote the
 * input (an unknown key's name, for example "Unrecognized key: \"jane@x.com\""),
 * so only messages written in this file are returned.
 */
function publicIssueMessage(issue: z.core.$ZodIssue): string {
  switch (issue.code) {
    case "unrecognized_keys":
      return "Unknown fields are not allowed";
    case "invalid_type":
      return "Wrong type or missing";
    case "too_small":
    case "too_big":
    case "invalid_format":
    case "custom":
      // Messages defined in inquirySchema above; none of them include input.
      return issue.message;
    default:
      return "Invalid value";
  }
}

export function createApp({ ai, breaker, audit, logger, rateLimitPerMinute = 60 }: AppDeps): Express {
  const app = express();

  app.disable("x-powered-by");
  // Not behind a proxy by default: never trust X-Forwarded-For from clients.
  app.set("trust proxy", false);
  // A JSON API never needs to be framed or run scripts.
  app.use(
    helmet({
      contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } },
    }),
  );
  app.use((req, res, next) => {
    res.locals.requestId = randomUUID();
    res.setHeader("X-Request-Id", res.locals.requestId as string);
    res.setHeader("Cache-Control", "no-store");
    next();
  });

  app.get("/health", (_req, res) => {
    res.json({ status: "ok", circuit: breaker.state });
  });

  app.post(
    "/secure-inquiry",
    rateLimit({
      windowMs: 60_000,
      limit: rateLimitPerMinute,
      standardHeaders: "draft-8",
      legacyHeaders: false,
      message: { error: "Too many requests" },
    }),
    express.json({ limit: "16kb", strict: true, type: "application/json" }),
    async (req, res) => {
      const requestId = res.locals.requestId as string;

      if (!req.is("application/json")) {
        res.status(415).json({ requestId, error: "Content-Type must be application/json" });
        return;
      }
      const parsed = inquirySchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          requestId,
          error: "Invalid request body",
          // Known field paths and fixed messages only, never submitted values
          // (unknown keys are reported without their names).
          details: parsed.error.issues.map((issue) => ({
            field: issue.code === "unrecognized_keys" ? "" : issue.path.join("."),
            message: publicIssueMessage(issue),
          })),
        });
        return;
      }
      const { userId, message } = parsed.data;

      // Step 1: sanitize before the message goes anywhere else.
      const { sanitized, redactions } = sanitize(message);

      // Step 2: mock AI call, protected by the circuit breaker. Only the
      // sanitized text is sent.
      let outcome: AuditOutcome;
      let answer: string | undefined;
      let retryAfterMs: number | undefined;
      const started = Date.now();
      try {
        answer = await breaker.execute((signal) => ai.generate(sanitized, signal));
        outcome = "answered";
      } catch (error) {
        if (error instanceof CircuitOpenError) {
          outcome = "circuit_open";
          retryAfterMs = error.retryAfterMs;
        } else {
          outcome = "ai_error";
        }
      }

      // Step 3: audit log. Original message encrypted, redacted one in plain text.
      // If the audit write fails the request fails: nothing is answered unaudited.
      await audit.append({ userId, originalMessage: message, redactedMessage: sanitized, redactions, outcome });

      logger.info("inquiry", {
        requestId,
        userId,
        outcome,
        circuit: breaker.state,
        aiMs: Date.now() - started,
        redactedEmails: redactions.EMAIL,
        redactedCards: redactions.CREDIT_CARD,
        redactedSsns: redactions.SSN,
      });

      if (outcome !== "answered") {
        if (retryAfterMs !== undefined) {
          res.setHeader("Retry-After", String(Math.max(1, Math.ceil(retryAfterMs / 1000))));
        }
        res.status(503).json({ requestId, status: "fallback", message: FALLBACK_MESSAGE });
        return;
      }

      res.status(200).json({ requestId, status: "ok", sanitizedMessage: sanitized, redactions, answer });
    },
  );

  app.use((_req, res) => {
    res.status(404).json({ requestId: res.locals.requestId as string, error: "Not found" });
  });

  const errorHandler: ErrorRequestHandler = (error: unknown, _req, res, _next) => {
    const requestId = res.locals.requestId as string;
    // body-parser errors carry a safe HTTP status (400 bad JSON, 413 too large).
    const status = (error as { status?: unknown }).status;
    if (typeof status === "number" && status >= 400 && status < 500) {
      const messages: Record<number, string> = { 400: "Malformed JSON", 413: "Request body too large" };
      res.status(status).json({ requestId, error: messages[status] ?? "Bad request" });
      return;
    }
    // Anything else: log the error type only and return a generic message.
    logger.error("unhandled_error", {
      requestId,
      errorName: error instanceof Error ? error.name : typeof error,
    });
    res.status(500).json({ requestId, error: "Internal server error" });
  };
  app.use(errorHandler);

  return app;
}
