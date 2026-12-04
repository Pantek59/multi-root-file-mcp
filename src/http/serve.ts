/**
 * Shared helpers for streaming file responses (used by /files and the public
 * server): single-range parsing and backpressured streaming from a FileHandle
 * opened by safeFs. Handles only fds - never user-supplied paths.
 */
import type { Response } from "express";
import type { OpenReadStreamResult } from "../safeFs.js";
import { mimeTypeFor } from "../mime.js";

export type RangeResult =
  { kind: "full" } | { kind: "partial"; start: number; end: number } | { kind: "unsatisfiable" };

/**
 * Parse a Range header. Only a single range is supported (brief section 7);
 * multiple ranges are IGNORED (the full content is served, per RFC 7233);
 * malformed or unsatisfiable ranges yield 416.
 */
export function parseRange(header: string | undefined, size: number): RangeResult {
  if (header === undefined) return { kind: "full" };
  if (!header.startsWith("bytes=")) return { kind: "unsatisfiable" };
  const spec = header.slice("bytes=".length).trim();
  const match = /^(\d*)-(\d*)$/.exec(spec);
  if (match === null) {
    // Anything we do not support (e.g. multiple ranges) means the header is
    // ignored and the full content is served.
    return { kind: "full" };
  }
  const startRaw = match[1] ?? "";
  const endRaw = match[2] ?? "";
  if (startRaw === "" && endRaw === "") return { kind: "unsatisfiable" };
  if (startRaw === "") {
    const n = Number.parseInt(endRaw, 10);
    if (!Number.isFinite(n) || n <= 0 || size <= 0) return { kind: "unsatisfiable" };
    const start = Math.max(0, size - n);
    return { kind: "partial", start, end: size - 1 };
  }
  const start = Number.parseInt(startRaw, 10);
  if (!Number.isFinite(start) || start >= Math.max(size, 0)) {
    return { kind: "unsatisfiable" };
  }
  if (endRaw === "") {
    return { kind: "partial", start, end: size - 1 };
  }
  const end = Number.parseInt(endRaw, 10);
  if (!Number.isFinite(end)) return { kind: "unsatisfiable" };
  if (end < start) return { kind: "unsatisfiable" };
  return { kind: "partial", start, end: Math.min(end, size - 1) };
}

export const NOT_FOUND_BODY = { error: "not found" } as const;

export interface SendFileOptions extends SendFileBase {
  /** Range request header, if any. */
  rangeHeader?: string | undefined;
}

export interface SendFileBase {
  opened: OpenReadStreamResult;
  /** Root-relative path used for Content-Type and audit. */
  relPath: string;
  isHead: boolean;
  /** Set Content-Disposition: attachment (authenticated downloads). */
  attach?: boolean;
  /** Extra headers (CSP sandbox etc.). */
  extraHeaders?: Readonly<Record<string, string>>;
  /** Called with the number of body bytes actually sent. */
  onBytes?: (bytes: number, status: number) => void;
}

/**
 * Stream a file (opened via safeFs.openReadStream) to the response.
 * Resolves with the HTTP status and body bytes once the transfer is done.
 */
export function sendFileStream(
  res: Response,
  opts: SendFileOptions,
): Promise<{ status: number; bytes: number }> {
  const { opened } = opts;
  const etag = opened.etag;
  const lastModified = new Date(opened.modifiedMs).toUTCString();
  const baseType = mimeTypeFor(opts.relPath.split("/").pop() ?? "");
  const disposition = opts.attach === true ? attachmentHeader(opts.relPath) : undefined;

  return new Promise((resolve) => {
    const range = parseRange(opts.rangeHeader, opened.size);

    const commonHeaders: Record<string, string | number> = {
      "X-Content-Type-Options": "nosniff",
      "Accept-Ranges": "bytes",
      ETag: etag,
      "Last-Modified": lastModified,
      "Cache-Control": "private, max-age=0, must-revalidate",
      ...(disposition !== undefined ? { "Content-Disposition": disposition } : {}),
    };
    for (const [k, v] of Object.entries(opts.extraHeaders ?? {})) {
      commonHeaders[k] = v;
    }

    if (range.kind === "unsatisfiable") {
      res.writeHead(416, {
        ...commonHeaders,
        "Content-Range": `bytes */${opened.size}`,
        "Content-Type": "application/json",
      });
      res.end(JSON.stringify({ error: "range not satisfiable" }));
      opts.onBytes?.(0, 416);
      resolve({ status: 416, bytes: 0 });
      return;
    }

    if (range.kind === "partial") {
      res.writeHead(206, {
        ...commonHeaders,
        "Content-Type": baseType,
        "Content-Range": `bytes ${range.start}-${range.end}/${opened.size}`,
        "Content-Length": range.end - range.start + 1,
      });
    } else {
      res.writeHead(200, {
        ...commonHeaders,
        "Content-Type": baseType,
        "Content-Length": opened.size,
      });
    }

    const status = range.kind === "partial" ? 206 : 200;
    if (opts.isHead) {
      opts.onBytes?.(0, status);
      res.end();
      resolve({ status, bytes: 0 });
      void opened.handle.close().catch(() => undefined);
      return;
    }

    const stream =
      range.kind === "partial"
        ? opened.handle.createReadStream({ start: range.start, end: range.end })
        : opened.handle.createReadStream();

    let sent = 0;
    stream.on("data", (chunk: Buffer | string) => {
      sent += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.length;
    });
    stream.on("error", () => {
      res.destroy();
    });
    stream.on("close", () => {
      if (sent === 0 && opened.size === 0) {
        sent = 0;
      }
      opts.onBytes?.(sent, status);
      resolve({ status, bytes: sent });
    });
    stream.pipe(res);
  });
}

/** attachment; filename="..." with a best-effort ASCII-safe fallback. */
function attachmentHeader(relPath: string): string {
  const base = relPath.split("/").pop() ?? relPath;
  let fallback = "";
  let needsRfc5987 = false;
  for (const ch of base) {
    if (ch === '"' || ch === "\\" || ch === "%" || ch === "\n" || ch === "\r") {
      needsRfc5987 = true;
      fallback += "_";
      continue;
    }
    const code = ch.charCodeAt(0);
    if (code < 0x20 || code > 0x7e) {
      needsRfc5987 = true;
      fallback += "_";
    } else {
      fallback += ch;
    }
  }
  return needsRfc5987
    ? `attachment; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(base)}`
    : `attachment; filename="${fallback || "download"}"`;
}
