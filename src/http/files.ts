/**
 * Authenticated file endpoint for large files (brief section 6):
 *   PUT /files/<path>    - streamed, atomic upload (create or replace, with
 *                          If-None-Match: * / If-Match preconditions)
 *   GET/HEAD /files/<path> - streamed download with Range support
 *
 * Bearer auth, permissions, path rules and denied globs are identical to the
 * MCP tools (same safeFs). Express body parsing is disabled for this route;
 * the raw request stream is piped to disk.
 */
import { Router, type RequestHandler } from "express";
import type { Request, Response } from "express";
import { FsError, fsError, httpStatusFor } from "../errors.js";
import { etagFor, etagMatches } from "../etag.js";
import { createTimeoutMiddleware } from "./timeout.js";
import { sendFileStream } from "./serve.js";
import type { SafeFs } from "../safeFs.js";
import type { AuthContext } from "../auth.js";
import type { Config } from "../config.js";
import type { AuditLogger } from "../audit.js";

export interface FilesRouterDeps {
  requireAuth: RequestHandler;
  safeFs: (ctx: AuthContext) => SafeFs;
  config: Config;
  audit: AuditLogger;
}

export function createFilesRouter(deps: FilesRouterDeps): Router {
  const router = Router();
  router.use(deps.requireAuth);
  router.use(createTimeoutMiddleware(deps.config.server.fileTimeoutMs));

  router.use((req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "PUT") {
      res.set("Allow", "GET, HEAD, PUT");
      res.status(405).json({ error: "method not allowed" });
      return;
    }
    next();
  });

  router.use((req, res, _next) => {
    void dispatch(req, res, deps).catch((err: unknown) => {
      const status = respondFsError(res, err);
      audit(deps, req, res, status ?? "error");
    });
  });

  return router;
}

const dispatch = async (req: Request, res: Response, deps: FilesRouterDeps): Promise<void> => {
  const auth = res.locals.auth as AuthContext;
  const sf = deps.safeFs(auth);
  const rel = decodeRel(req.path);
  if (req.method === "PUT") {
    await handlePut(req, res, deps, sf, rel, auth);
  } else {
    await handleGet(req, res, deps, sf, rel, auth);
  }
};

// ---------------------------------------------------------------------------
// path decoding
// ---------------------------------------------------------------------------

/** Inside the /files router, req.path is the raw, undecoded sub-path. */
function decodeRel(reqPath: string): string {
  let s = reqPath;
  if (s.startsWith("/")) s = s.slice(1);
  try {
    return decodeURIComponent(s);
  } catch {
    throw fsError("InvalidPath", "invalid path: malformed percent-encoding");
  }
}

// ---------------------------------------------------------------------------
// permissions / error responses
// ---------------------------------------------------------------------------

function permissionDenied(res: Response, permission: string): boolean {
  res
    .status(403)
    .json({ error: `permission denied: this token does not grant the "${permission}" permission` });
  return true;
}

/**
 * Map a typed error to a status/error body and send it. Returns the status
 * (so the caller can audit), or null when the response had already ended.
 */
function respondFsError(res: Response, err: unknown): number | null {
  if (res.writableEnded) return null;
  const status = httpStatusFor(err);
  const body = err instanceof FsError ? { error: fsMessage(err) } : { error: "internal error" };
  res.status(status).json(body);
  return status;
}

/**
 * Safe message text for HTTP bodies: root-relative paths only, and a few kinds
 * get uniform wording (missing/denied/escaping are indistinguishable).
 */
function fsMessage(err: FsError): string {
  switch (err.kind) {
    case "NotFound":
      return "not found";
    case "InvalidPath":
    case "PermissionDenied":
    case "TooLarge":
    case "NotEmpty":
    case "Conflict":
      return err.message;
    case "AlreadyExists":
      return "already exists";
    case "NotAFile":
    case "NotADirectory":
      return "not a regular file";
    default:
      return "error";
  }
}

function header(req: Request, name: string): string | undefined {
  const v = req.headers[name];
  if (typeof v === "string") return v;
  if (Array.isArray(v)) return v[0];
  return undefined;
}

function audit(
  deps: FilesRouterDeps,
  req: Request,
  res: Response,
  status: number | string,
  bytes?: number,
): void {
  try {
    const auth = res.locals.auth as AuthContext | undefined;
    deps.audit.audit({
      root: auth?.rootName ?? "unknown",
      surface: "files",
      op: req.method.toLowerCase(),
      path: decodeSafe(req.path),
      status,
      ...(bytes !== undefined ? { bytes } : {}),
      ip: req.ip ?? "unknown",
    });
  } catch {
    /* never let audit failures break the response */
  }
}

function decodeSafe(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/^\/+/, ""));
  } catch {
    return raw;
  }
}

// ---------------------------------------------------------------------------
// upload (PUT)
// ---------------------------------------------------------------------------

interface PutDecision {
  mode: "create" | "replace";
  usedIfNoneMatch: boolean;
}

async function handlePut(
  req: Request,
  res: Response,
  deps: FilesRouterDeps,
  sf: SafeFs,
  rel: string,
  auth: AuthContext,
): Promise<void> {
  const max = deps.config.limits.httpMaxFileBytes;

  // Conditional headers decide mode + permissions (brief section 6).
  const inm = header(req, "if-none-match");
  const im = header(req, "if-match");
  const inmStar = inm !== undefined && inm.trim() === "*";
  const hasInm = inm !== undefined && inm.trim().length > 0;
  const hasIm = im !== undefined && im.trim().length > 0;

  if (hasInm && !inmStar) {
    res.status(400).json({ error: "unsupported precondition: If-None-Match must be '*'" });
    audit(deps, req, res, 400);
    return;
  }
  if (inmStar && hasIm) {
    res.status(400).json({ error: "use either If-None-Match or If-Match, not both" });
    audit(deps, req, res, 400);
    return;
  }

  let decision: PutDecision;
  if (inmStar) {
    if (!auth.permissions.has("create")) {
      permissionDenied(res, "create");
      audit(deps, req, res, 403);
      return;
    }
    const exists = await sf.statEntry(rel);
    if (exists !== null) {
      res.status(412).json({ error: "precondition failed: file exists" });
      audit(deps, req, res, 412);
      return;
    }
    decision = { mode: "create", usedIfNoneMatch: true };
  } else if (hasIm) {
    if (!auth.permissions.has("update")) {
      permissionDenied(res, "update");
      audit(deps, req, res, 403);
      return;
    }
    const cur = await sf.statEntry(rel);
    if (cur === null) {
      res.status(412).json({ error: "precondition failed: file does not exist" });
      audit(deps, req, res, 412);
      return;
    }
    if (cur.type !== "file") {
      res.status(400).json({ error: "cannot replace a directory" });
      audit(deps, req, res, 400);
      return;
    }
    if (!etagMatches(im, cur.etag ?? "")) {
      res.status(412).json({ error: "precondition failed: etag mismatch" });
      audit(deps, req, res, 412);
      return;
    }
    decision = { mode: "replace", usedIfNoneMatch: false };
  } else {
    const cur = await sf.statEntry(rel);
    if (cur !== null) {
      if (!auth.permissions.has("update")) {
        permissionDenied(res, "update");
        audit(deps, req, res, 403);
        return;
      }
      if (cur.type !== "file") {
        res.status(400).json({ error: "cannot replace a directory" });
        audit(deps, req, res, 400);
        return;
      }
      decision = { mode: "replace", usedIfNoneMatch: false };
    } else {
      if (!auth.permissions.has("create")) {
        permissionDenied(res, "create");
        audit(deps, req, res, 403);
        return;
      }
      decision = { mode: "create", usedIfNoneMatch: false };
    }
  }

  // Content-Length pre-check: reject 413 before reading a single body byte.
  const clRaw = header(req, "content-length");
  if (clRaw !== undefined && clRaw.trim() !== "") {
    if (!/^\d+$/.test(clRaw.trim())) {
      res.status(400).json({ error: "invalid Content-Length" });
      audit(deps, req, res, 400);
      return;
    }
    const cl = Number.parseInt(clRaw.trim(), 10);
    if (cl > max) {
      res
        .status(413)
        .json({ error: `payload too large: Content-Length exceeds the limit of ${max} bytes` });
      res.on("finish", () => req.destroy());
      req.resume(); // drain politely so the client can read the response
      audit(deps, req, res, 413);
      return;
    }
  }

  let target;
  try {
    target = await sf.openWriteStream(rel, decision.mode);
  } catch (err) {
    // In create mode a NotFound means "parent missing" or "refused location" -
    // both surface as 409 with an identical body (no distinction between them).
    if (err instanceof FsError && err.kind === "NotFound") {
      res.status(409).json({ error: "conflict" });
    } else {
      respondFsError(res, err);
    }
    audit(deps, req, res, res.statusCode);
    return;
  }

  let received = 0;

  try {
    for await (const chunk of req) {
      received += (chunk as Buffer).length;
      if (received > max) {
        await target.abort();
        res.status(413).json({ error: "payload too large" });
        res.on("finish", () => req.destroy());
        audit(deps, req, res, 413);
        return;
      }
      await target.handle.write(chunk as Buffer);
    }
    await target.commit();
  } catch (err) {
    await target.abort().catch(() => undefined);
    if (err instanceof FsError && err.kind === "AlreadyExists") {
      const status = decision.usedIfNoneMatch ? 412 : 409;
      const body = decision.usedIfNoneMatch
        ? { error: "precondition failed: file exists" }
        : { error: "conflict: file exists" };
      res.status(status).json(body);
    } else if (!res.writableEnded) {
      res.status(400).json({ error: "upload aborted" });
    }
    audit(deps, req, res, res.statusCode);
    return;
  }

  const st = await sf.statEntry(rel);
  const status = decision.mode === "create" ? 201 : 200;
  audit(deps, req, res, status, received);
  try {
    if (!res.writableEnded) {
      res.status(status).json({
        path: rel,
        size: st?.size ?? received,
        etag: st?.etag ?? etagFor(st?.size ?? received, st?.modifiedMs ?? Date.now()),
        modifiedMs: st?.modifiedMs ?? Date.now(),
      });
    }
  } catch {
    // Client hung up right after uploading; the file is committed either way.
    res.destroy();
  }
}

// ---------------------------------------------------------------------------
// download (GET / HEAD)
// ---------------------------------------------------------------------------

async function handleGet(
  req: Request,
  res: Response,
  deps: FilesRouterDeps,
  sf: SafeFs,
  rel: string,
  auth: AuthContext,
): Promise<void> {
  if (!auth.permissions.has("read")) {
    permissionDenied(res, "read");
    audit(deps, req, res, 403);
    return;
  }
  const cur = await sf.statEntry(rel);
  if (cur === null) {
    res.status(404).json({ error: "not found" });
    audit(deps, req, res, 404);
    return;
  }
  if (cur.type === "directory") {
    res.status(400).json({
      error: "cannot download a directory",
      hint: "use the MCP list_directory tool instead",
    });
    audit(deps, req, res, 400);
    return;
  }
  const opened = await sf.openReadStream(rel);
  const out = await sendFileStream(res, {
    opened,
    relPath: rel,
    isHead: req.method === "HEAD",
    attach: true,
    rangeHeader: header(req, "range"),
  });
  audit(deps, req, res, out.status, out.bytes);
}
