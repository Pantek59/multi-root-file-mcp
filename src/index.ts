/**
 * Bootstrap (brief sections 10, 14): Express app on one port with three
 * surfaces - /mcp (MCP tools), /files (authenticated transfer) and public
 * read-only serving - plus /health, rate limiting, audit logging and graceful
 * shutdown. Route order matters: the public key route is registered LAST.
 */
import express, { type Express } from "express";
import type { ErrorRequestHandler, NextFunction, Request, Response } from "express";
import type { Server } from "node:http";
import helmet from "helmet";
import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import { loadConfig, ConfigError } from "./config.js";
import type { Config } from "./config.js";
import { Authenticator, PublicKeys } from "./auth.js";
import type { AuthContext } from "./auth.js";
import { SafeFs } from "./safeFs.js";
import { createRateLimiter } from "./rateLimit.js";
import { createAuditLogger } from "./audit.js";
import type { AuditLogger } from "./audit.js";
import { createMcpRouter } from "./mcp/server.js";
import { createFilesRouter } from "./http/files.js";
import { createPublicRouter } from "./http/publicServe.js";

export interface AppHandle {
  app: Express;
  audit: AuditLogger;
  limiter: ReturnType<typeof createRateLimiter>;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1"]);

const SHUTDOWN_GRACE_MS = 10_000;

export function createApp(config: Config, audit: AuditLogger = createAuditLogger()): AppHandle {
  const app = express();
  app.disable("x-powered-by");
  // trustProxy=true trusts exactly one proxy hop: the client IP is derived
  // from X-Forwarded-For without trusting a client-supplied first entry.
  app.set("trust proxy", config.server.trustProxy ? 1 : false);

  const authenticator = new Authenticator(config.roots);
  // The advertised main origin is exempt from subdomain routing so key/alias
  // path serving keeps working even when it sits inside the hostSuffix domain.
  let mainHost = "";
  try {
    mainHost = new URL(config.server.publicBaseUrl).hostname.toLowerCase();
  } catch {
    /* invalid publicBaseUrl: no exemption (schema normally guarantees validity) */
  }
  const publicKeys = new PublicKeys(config.roots, config.publicServing.hostSuffix, mainHost);
  const limiter = createRateLimiter({
    enabled: config.server.rateLimit.enabled,
    windowMs: config.server.rateLimit.windowMs,
    maxFailures: config.server.rateLimit.maxFailures,
  });

  const safeFsByRoot = new Map<string, SafeFs>();
  const contextByRoot = new Map<string, AuthContext>();
  for (const root of config.roots) {
    safeFsByRoot.set(root.name, new SafeFs(root.rootRealPath, [...root.deniedGlobs]));
    contextByRoot.set(root.name, {
      rootName: root.name,
      rootRealPath: root.rootRealPath,
      permissions: root.permissions,
      deniedGlobs: root.deniedGlobs,
    });
  }
  const safeFsFor = (ctx: AuthContext): SafeFs => {
    const cached = safeFsByRoot.get(ctx.rootName);
    if (cached !== undefined) return cached;
    return new SafeFs(ctx.rootRealPath, [...ctx.deniedGlobs]);
  };

  const requireAuth =
    (surface: "mcp" | "files"): RequestHandlerLike =>
    (req, res, next) => {
      const ip = req.ip ?? "unknown";
      if (limiter.blocked(ip)) {
        audit.audit({ root: "unknown", surface, op: "auth", status: 429, ip });
        res
          .status(429)
          .set("Retry-After", String(Math.max(1, limiter.retryAfterSeconds(ip))))
          .json({ error: "too many requests" });
        return;
      }
      const ctx = authenticator.authenticate(req.headers.authorization);
      if (ctx === null) {
        limiter.fail(ip);
        audit.audit({ root: "unknown", surface, op: "auth", status: 401, ip });
        res.status(401).set("WWW-Authenticate", "Bearer").json({ error: "unauthorized" });
        return;
      }
      limiter.success(ip);
      res.locals.auth = ctx;
      next();
    };

  // Per-request ID surfaced on responses and in unexpected-error logs.
  app.use((req, res, next) => {
    const id = randomUUID();
    req.requestId = id;
    res.locals.requestId = id;
    res.setHeader("X-Request-Id", id);
    next();
  });

  // Helmet defaults on the JSON routes (brief section 10).
  app.use("/mcp", helmet());
  app.use("/health", helmet());

  app.get("/health", (_req, res) => {
    res.status(200).json({ status: "ok" });
  });

  app.use(
    "/mcp",
    createMcpRouter({
      requireAuth: requireAuth("mcp"),
      safeFs: safeFsFor,
      config,
      audit,
    }),
  );

  app.use(
    "/files",
    createFilesRouter({
      requireAuth: requireAuth("files"),
      safeFs: safeFsFor,
      config,
      audit,
    }),
  );

  // Registered LAST (brief section 7): parses <publicKey> as the first path
  // segment. Earlier routes (/mcp, /files, /health) always win first.
  app.use(
    "/",
    createPublicRouter({
      publicKeys,
      rootContext: (name) => contextByRoot.get(name),
      safeFs: safeFsFor,
      config,
      audit,
      limiter,
    }),
  );

  app.use((_req, res) => {
    res.status(404).json({ error: "not found" });
  });

  const errorHandler: ErrorRequestHandler = (err, req, res, _next) => {
    const requestId = res.locals.requestId as string | undefined;
    if (res.writableEnded || res.headersSent) {
      audit.logger.error({
        kind: "lateError",
        requestId,
        msg: err instanceof Error ? err.message : String(err),
      });
      res.destroy();
      return;
    }
    const errType = (err as { type?: string; statusCode?: number }).type;
    if (err instanceof ConfigError) {
      res.status(500).json({ error: "internal error", ...(requestId ? { requestId } : {}) });
      return;
    }
    if (errType === "entity.too.large" || (err as { status?: number }).status === 413) {
      res.status(413).json({ error: "payload too large" });
      return;
    }
    if (errType === "entity.parse.failed") {
      res.status(400).json({ error: "invalid JSON body" });
      return;
    }
    audit.logger.error({
      kind: "unhandledError",
      requestId,
      url: req.url,
      msg: err instanceof Error ? err.message : String(err),
      stack: err instanceof Error ? err.stack : undefined,
    });
    res.status(500).json({ error: "internal error", ...(requestId ? { requestId } : {}) });
  };
  app.use(errorHandler);

  return { app, audit, limiter };
}

type RequestHandlerLike = (req: Request, res: Response, next: NextFunction) => void;

export async function main(): Promise<void> {
  let config: Config;
  try {
    config = await loadConfig();
  } catch (err) {
    if (err instanceof ConfigError) {
      console.error(err.message);
      process.exit(1);
    }
    throw err;
  }

  const { app, audit } = createApp(config);

  if (config.roots.length === 0) {
    audit.logger.warn("no roots configured; every token will be rejected");
  }
  // When HOST/PORT are explicitly set (e.g. Docker), the operator has already
  // made the binding decision - the non-loopback warning is suppressed.
  if (process.env.HOST === undefined && !LOOPBACK_HOSTS.has(config.server.host)) {
    audit.logger.warn(
      { host: config.server.host },
      "binding to a non-loopback address; the server is meant to run behind a local reverse proxy",
    );
  }

  const server: Server = await new Promise((resolve, reject) => {
    const s = app.listen(config.server.port, config.server.host, () => resolve(s));
    s.on("error", reject);
  });
  audit.logger.info({
    kind: "startup",
    host: config.server.host,
    port: config.server.port,
    roots: config.roots.map((r) => r.name),
    publicRoots: config.roots.filter((r) => r.publicKey !== undefined).length,
  });

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    audit.logger.info({ kind: "shutdown", signal, graceMs: SHUTDOWN_GRACE_MS });
    // Stop accepting; let in-flight requests finish within the grace period.
    server.close(() => {
      audit.logger.info({ kind: "shutdown", stage: "closed" });
      process.exit(0);
    });
    setTimeout(() => {
      server.closeAllConnections?.();
    }, SHUTDOWN_GRACE_MS - 500).unref();
    setTimeout(() => process.exit(0), SHUTDOWN_GRACE_MS).unref();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

const isMain =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  void main().catch((err: unknown) => {
    console.error(String(err));
    process.exit(1);
  });
}
