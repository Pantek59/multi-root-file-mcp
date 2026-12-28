/**
 * Public read-only file server (brief section 7): GET/HEAD /<publicKey>/<path>.
 * No auth header; the (base64url) key is the credential. Only roots that have
 * a publicKey are served. Unknown keys, missing files, denied paths and
 * escaping paths all return the same 404 JSON body.
 */
import { Router } from "express";
import type { Request, Response } from "express";
import { fsError } from "../errors.js";
import { publicKeyFingerprint } from "../auth.js";
import { sendFileStream, NOT_FOUND_BODY } from "./serve.js";
import { createTimeoutMiddleware } from "./timeout.js";
import type { SafeFs } from "../safeFs.js";
import type { AuthContext, PublicKeys } from "../auth.js";
import type { Config } from "../config.js";
import type { AuditLogger } from "../audit.js";
import type { RateLimiter } from "../rateLimit.js";

export interface PublicRouterDeps {
  publicKeys: PublicKeys;
  /** AuthContext by root name (for roots that have a publicKey). */
  rootContext: (rootName: string) => AuthContext | undefined;
  safeFs: (ctx: AuthContext) => SafeFs;
  config: Config;
  audit: AuditLogger;
  limiter: RateLimiter;
}

/** Split the first path segment (the public key) from the rest. */
function splitKeyPath(reqPath: string): { key: string; subPath: string } {
  const firstSlash = reqPath.indexOf("/", 1);
  if (firstSlash === -1) {
    return { key: reqPath.slice(1), subPath: "/" };
  }
  return { key: reqPath.slice(1, firstSlash), subPath: reqPath.slice(firstSlash) };
}

export function createPublicRouter(deps: PublicRouterDeps): Router {
  const router = Router();
  router.use(createTimeoutMiddleware(deps.config.server.fileTimeoutMs));

  router.use((req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.set("Allow", "GET, HEAD");
      res.status(405).json({ error: "method not allowed" });
      return;
    }
    next();
  });

  router.use((req, res, _next) => {
    // Per-root subdomain hosting: a Host under the configured suffix is
    // public-app space. An exact "<alias>.<suffix>" match serves its root
    // directly (no key segment); other hosts under the suffix are uniform
    // 404s that do not count as auth failures. Everything else falls through
    // to the key/alias path dispatch on the main origin.
    const match = deps.publicKeys.matchHost(req.hostname ?? "");
    void dispatch(req, res, deps, match).catch(() => {
      // Any internal hiccup must look exactly like a plain 404 here.
      uniform404(res);
    });
  });

  return router;
}

function uniform404(res: Response): void {
  if (res.writableEnded) return;
  res.status(404).json(NOT_FOUND_BODY);
}

const dispatch = async (
  req: Request,
  res: Response,
  deps: PublicRouterDeps,
  host: { routed: boolean; rootName: string | null } = { routed: false, rootName: null },
): Promise<void> => {
  const ip = req.ip ?? "unknown";
  const op = req.method === "HEAD" ? "head" : "get";
  // Host-routed requests carry the file path directly; key-routed requests
  // carry "<key>/<path>" and get the key split off first.
  const { key, subPath } = host.routed ? { key: "", subPath: req.path } : splitKeyPath(req.path);
  const keyFp = key.length > 0 ? publicKeyFingerprint(key) : undefined;

  if (deps.limiter.blocked(ip)) {
    const retry = Math.max(1, deps.limiter.retryAfterSeconds(ip));
    res.status(429).set("Retry-After", String(retry)).json({ error: "too many requests" });
    deps.audit.audit({
      root: "unknown",
      surface: "public",
      op,
      path: subPath,
      status: 429,
      ...(keyFp !== undefined ? { keyFp } : {}),
      ip,
    });
    return;
  }

  let rootName: string | null;
  if (host.routed) {
    rootName = host.rootName;
  } else {
    rootName = key.length > 0 ? deps.publicKeys.lookup(key) : null;
  }
  if (rootName === null) {
    // Only key misses are auth failures; unknown subdomains under the suffix
    // are enumerable by design and must not trip the rate limiter.
    if (!host.routed) deps.limiter.fail(ip);
    uniform404(res);
    auditPublic(deps, "unknown", op, subPath, "", 404, req, keyFp);
    return;
  }
  const auth = deps.rootContext(rootName);
  if (auth === undefined) {
    // Key matched a root, but no context (should not happen) - uniform 404.
    uniform404(res);
    auditPublic(deps, rootName, op, subPath, "", 404, req, keyFp);
    return;
  }

  const sf = deps.safeFs(auth);
  let rel: string;
  try {
    // decode + validate/normalise (rejected shapes are uniform 404s)
    rel = sf.validateRel(decodeRel(subPath));
  } catch {
    uniform404(res);
    auditPublic(deps, rootName, op, subPath, "", 404, req, keyFp);
    return;
  }

  // statEntry is null for missing, denied or escaping paths; it throws
  // InvalidPath for malformed ones - all are uniform 404s here.
  let entry = null;
  try {
    entry = await sf.statEntry(rel);
  } catch {
    entry = null;
  }

  if (entry === null) {
    uniform404(res);
    auditPublic(deps, rootName, op, subPath, rel, 404, req, keyFp);
    return;
  }

  if (entry.type === "directory") {
    // Redirect directory requests to the slashed form, key preserved - only
    // after key and directory have been validated.
    if (!req.path.endsWith("/")) {
      const search = req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : "";
      res.status(301).set("Location", `${req.path}/${search}`);
      // Express omits the body automatically for HEAD.
      res.send("Moved Permanently. Redirecting to the slashed directory path.\n");
      auditPublic(deps, rootName, op, subPath, rel, 301, req, keyFp);
      return;
    }
    const indexRel = rel === "" ? "index.html" : `${rel}/index.html`;
    let indexStat = null;
    try {
      indexStat = await sf.statEntry(indexRel);
    } catch {
      indexStat = null;
    }
    if (indexStat === null || indexStat.type !== "file") {
      uniform404(res); // no directory listings, ever
      auditPublic(deps, rootName, op, req.path, indexRel, 404, req, keyFp);
      return;
    }
    await serveFile(
      deps,
      sf,
      auth,
      indexRel,
      indexStat.modifiedMs,
      req,
      res,
      op,
      keyFp,
      rootName,
      false,
      host.routed,
    );
    return;
  }

  await serveFile(
    deps,
    sf,
    auth,
    rel,
    entry.modifiedMs,
    req,
    res,
    op,
    keyFp,
    rootName,
    true,
    host.routed,
  );
};

async function serveFile(
  deps: PublicRouterDeps,
  sf: SafeFs,
  _auth: AuthContext,
  rel: string,
  _modifiedMs: number,
  req: Request,
  res: Response,
  op: string,
  keyFp: string | undefined,
  rootName: string,
  direct: boolean,
  hostRouted: boolean,
): Promise<void> {
  const opened = await sf.openReadStream(rel);
  const extraHeaders: Record<string, string> = {};
  if (!hostRouted && deps.config.publicServing.cspSandbox) {
    // Key/alias path serving shares the main origin: HTML/JS reachable through
    // the MCP tools cannot run with the server's origin privileges. Host-routed
    // subdomains are real per-app origins instead (their SPAs need cookies and
    // localStorage) and must not be sandboxed.
    extraHeaders["Content-Security-Policy"] = "sandbox";
  }
  extraHeaders["Referrer-Policy"] = "no-referrer";
  const out = await sendFileStream(res, {
    opened,
    relPath: rel,
    isHead: req.method === "HEAD",
    attach: false,
    extraHeaders,
    rangeHeader: req.headers.range,
  });
  auditPublic(
    deps,
    rootName,
    op,
    direct ? req.path : `${req.path}index.html`,
    rel,
    out.status,
    req,
    keyFp,
    out.bytes,
  );
}

function decodeRel(reqPath: string): string {
  let s = reqPath;
  if (s.startsWith("/")) s = s.slice(1);
  try {
    return decodeURIComponent(s);
  } catch {
    throw fsError("InvalidPath", "malformed percent-encoding");
  }
}

function auditPublic(
  deps: PublicRouterDeps,
  root: string,
  op: string,
  rawPath: string,
  rel: string,
  status: number,
  req: Request,
  keyFp: string | undefined,
  bytes?: number,
): void {
  try {
    deps.audit.audit({
      root,
      surface: "public",
      op,
      path: rel || rawPath,
      status,
      ...(bytes !== undefined ? { bytes } : {}),
      ...(keyFp !== undefined ? { keyFp } : {}),
      ip: req.ip ?? "unknown",
    });
  } catch {
    /* never break the response for logging */
  }
}
