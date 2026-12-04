/**
 * Structured audit logging (brief section 10).
 *
 * One JSON line per event via pino. Never logs tokens, public keys or file
 * contents; public requests log only a 4-character SHA-256 fingerprint of the
 * key.
 */
import pino from "pino";

export type AuditSurface = "mcp" | "files" | "public";

export interface AuditEvent {
  root: string; // root name or "unknown"
  surface: AuditSurface;
  /** Operation: tool name, http method/op, or "auth". */
  op: string;
  /** Root-relative path(s) involved, e.g. "a -> b" for move/copy. */
  path?: string;
  /** Result or HTTP status: "ok" | "error" | numeric status. */
  status: string | number;
  bytes?: number;
  ip?: string;
  /** For public requests: fingerprint of the presented key, not the key. */
  keyFp?: string;
}

export type AuditLogger = {
  audit(event: AuditEvent): void;
  /** Lifecycle/error logs (never request content). */
  logger: pino.Logger;
};

export function createAuditLogger(destination?: NodeJS.WritableStream): AuditLogger {
  const logger =
    destination === undefined
      ? pino({ level: process.env.LOG_LEVEL ?? "info" })
      : pino({ level: process.env.LOG_LEVEL ?? "info" }, destination);
  return {
    logger,
    audit(event) {
      logger.info({ kind: "audit", ...event });
    },
  };
}
