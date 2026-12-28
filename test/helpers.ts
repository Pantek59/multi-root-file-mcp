/**
 * Shared test helpers: temporary roots, programmatic Config assembly, a test
 * server with captured audit lines, raw HTTP, MCP fetch and an SDK client.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { Writable } from "node:stream";
import type { Config, ConfigRoot } from "../src/config.js";
import type { AuditEvent } from "../src/audit.js";
import { createAuditLogger } from "../src/audit.js";
import { createApp } from "../src/index.js";

let tmpCounter = 0;

/** One base temp dir; roots are sibling subdirs (good for sibling tests). */
export function makeBaseDir(prefix = "mcpfs"): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), `${prefix}-${process.pid}-${tmpCounter++}-`));
}

export function subdir(base: string, name: string): string {
  const p = path.join(base, name);
  fs.mkdirSync(p, { recursive: true });
  return p;
}

export function tokenPair(): { token: string; tokenHash: string } {
  const token = `mcp_${crypto.randomBytes(32).toString("base64url")}`;
  const tokenHash = `sha256:${crypto.createHash("sha256").update(token, "utf8").digest("hex")}`;
  return { token, tokenHash };
}

export function newPublicKey(bytes = 24): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

export interface RootSpec {
  name: string;
  dir: string;
  permissions?: readonly string[];
  publicKey?: string | undefined;
  publicAlias?: string | undefined;
  deniedGlobs?: readonly string[];
}

export interface BuiltRoot {
  spec: RootSpec;
  context: ConfigRoot;
  token: string;
}

export function buildRoot(spec: RootSpec): BuiltRoot {
  const { token, tokenHash } = tokenPair();
  const context: ConfigRoot = {
    name: spec.name,
    tokenHash,
    tokenDigest: Buffer.from(tokenHash.slice("sha256:".length), "hex"),
    rootRealPath: fs.realpathSync(spec.dir),
    permissions: new Set(spec.permissions ?? ["read", "create", "update", "delete"]),
    ...(spec.publicKey !== undefined ? { publicKey: spec.publicKey } : {}),
    ...(spec.publicAlias !== undefined ? { publicAlias: spec.publicAlias } : {}),
    deniedGlobs: spec.deniedGlobs ?? [],
  };
  return { spec, context, token };
}

export interface ServerOverrides {
  publicBaseUrl?: string;
  trustProxy?: boolean;
  rateLimit?: { enabled: boolean; windowMs: number; maxFailures: number };
  mcpMaxFileBytes?: number;
  httpMaxFileBytes?: number;
  cspSandbox?: boolean;
  hostSuffix?: string;
  createMissingRoots?: boolean;
}

export interface BuiltConfig {
  config: Config;
  /** Raw bearer token per root name. */
  tokens: Map<string, string>;
  /** Public key per root name (where configured). */
  publicKeys: Map<string, string>;
  /** Public alias per root name (where configured). */
  publicAliases: Map<string, string>;
}

export function buildConfig(rootSpecs: RootSpec[], overrides: ServerOverrides = {}): BuiltConfig {
  const built = rootSpecs.map(buildRoot);
  const config: Config = {
    server: {
      host: "127.0.0.1",
      port: 0,
      trustProxy: overrides.trustProxy ?? true,
      publicBaseUrl: overrides.publicBaseUrl ?? "http://127.0.0.1",
      createMissingRoots: overrides.createMissingRoots ?? false,
      mcpTimeoutMs: 60_000,
      fileTimeoutMs: 300_000,
      rateLimit: overrides.rateLimit ?? { enabled: true, windowMs: 60_000, maxFailures: 20 },
    },
    limits: {
      mcpMaxFileBytes: overrides.mcpMaxFileBytes ?? 1024 * 1024,
      httpMaxFileBytes: overrides.httpMaxFileBytes ?? 10 * 1024 * 1024,
    },
    publicServing: {
      cspSandbox: overrides.cspSandbox ?? true,
      ...(overrides.hostSuffix !== undefined ? { hostSuffix: overrides.hostSuffix } : {}),
    },
    roots: built.map((b) => b.context),
  };
  return {
    config,
    tokens: new Map(built.map((b) => [b.context.name, b.token] as const)),
    publicKeys: new Map(
      built
        .filter((b) => b.context.publicKey !== undefined)
        .map((b) => [b.context.name, b.context.publicKey as string] as const),
    ),
    publicAliases: new Map(
      built
        .filter((b) => b.context.publicAlias !== undefined)
        .map((b) => [b.context.name, b.context.publicAlias as string] as const),
    ),
  };
}

export interface TestServer {
  port: number;
  baseUrl: string;
  app: import("express").Express;
  config: Config;
  rawAuditLines: string[];
  auditLines(): AuditEvent[];
  close(): Promise<void>;
}

export async function startServer(
  config: Config,
  hooks: { onLine?: (line: string) => void } = {},
): Promise<TestServer> {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      const s = chunk.toString();
      lines.push(s);
      hooks.onLine?.(s);
      cb();
    },
  });
  const audit = createAuditLogger(stream);
  const handle = createApp(config, audit);
  const server = await new Promise<import("node:http").Server>((resolve, reject) => {
    const s = handle.app.listen(0, "127.0.0.1", () => resolve(s));
    s.on("error", reject);
  });
  const addr = server.address();
  if (addr === null || typeof addr === "string") throw new Error("no port");
  const port = addr.port;
  return {
    port,
    baseUrl: `http://127.0.0.1:${port}`,
    app: handle.app,
    config,
    rawAuditLines: lines,
    auditLines() {
      return lines
        .filter((l) => l.trim() !== "")
        .map((l) => JSON.parse(l) as AuditEvent & Record<string, unknown>);
    },
    close() {
      server.closeAllConnections?.();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

// ---------------------------------------------------------------------------
// raw HTTP (for streaming/abort/chunked tests supertest cannot express)
// ---------------------------------------------------------------------------

export interface RawResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
  aborted?: boolean;
}

export async function rawRequest(
  port: number,
  opts: {
    method: string;
    path: string;
    headers?: Record<string, string>;
    chunks?: Buffer[];
    chunkDelayMs?: number;
    abortAfterBytes?: number;
    /** Expect/allow the server to reset the connection (hostile-body tests). */
    allowConnectionError?: boolean;
  },
): Promise<RawResult> {
  const http = await import("node:http");
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, method: opts.method, path: opts.path, headers: opts.headers },
      (res) => {
        const parts: Buffer[] = [];
        res.on("data", (c: Buffer) => parts.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(parts),
          }),
        );
        res.on("error", reject);
      },
    );
    req.on("error", (err) => {
      if (opts.abortAfterBytes !== undefined || opts.allowConnectionError === true) {
        resolve({ status: 0, headers: {}, body: Buffer.alloc(0), aborted: true });
      } else {
        reject(err);
      }
    });
    const chunks = opts.chunks ?? [];
    let i = 0;
    const sendNext = (): void => {
      if (i >= chunks.length) {
        req.end();
        return;
      }
      const chunk = chunks[i] ?? Buffer.alloc(0);
      i += 1;
      // Stream in slices and yield the event loop between them - single giant
      // socket writes can be truncated by loopback buffering quirks.
      const slice = 64 * 1024;
      let pos = 0;
      const pump = (): void => {
        if (pos >= chunk.length) {
          finishChunk();
          return;
        }
        const next = chunk.subarray(pos, pos + slice);
        pos += next.length;
        if (!req.write(next)) {
          req.once("drain", () => setImmediate(pump));
          return;
        }
        setImmediate(pump);
      };
      const finishChunk = (): void => {
        if (opts.abortAfterBytes !== undefined && i >= opts.abortAfterBytes) {
          req.destroy();
          resolve({ status: 0, headers: {}, body: Buffer.alloc(0), aborted: true });
          return;
        }
        if (opts.chunkDelayMs !== undefined && opts.chunkDelayMs > 0) {
          setTimeout(sendNext, opts.chunkDelayMs);
        } else {
          setImmediate(sendNext);
        }
      };
      pump();
    };
    sendNext();
    if (chunks.length === 0) req.end();
  });
}

// ---------------------------------------------------------------------------
// MCP raw JSON-RPC over fetch
// ---------------------------------------------------------------------------

export interface McpHttpResult {
  status: number;
  contentType: string;
  json?: Record<string, unknown>;
  text: string;
}

export async function mcpFetch(
  port: number,
  token: string | undefined,
  body: unknown,
): Promise<McpHttpResult> {
  const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(token !== undefined ? { authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  const contentType = res.headers.get("content-type") ?? "";
  let json: Record<string, unknown> | undefined;
  if (contentType.includes("application/json")) {
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      json = undefined;
    }
  } else if (contentType.includes("text/event-stream")) {
    // take the last data: line
    const lines = text.split("\n").filter((l) => l.startsWith("data:"));
    const last = lines[lines.length - 1];
    if (last !== undefined) {
      try {
        json = JSON.parse(last.slice("data:".length).trim()) as Record<string, unknown>;
      } catch {
        json = undefined;
      }
    }
  }
  return { status: res.status, contentType, json, text };
}

export const PNG_1PX_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

export async function eventually(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 2000,
): Promise<boolean> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    if (await predicate()) return true;
    await new Promise((r) => setTimeout(r, 20));
  }
  return await predicate();
}
