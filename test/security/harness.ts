/**
 * Shared harness for the security suites: multi-root setup with distinct
 * permission profiles, plus helpers for MCP calls, /files HTTP and public HTTP.
 */
import fs from "node:fs";
import path from "node:path";
import {
  buildConfig,
  buildRoot,
  mcpFetch,
  rawRequest,
  makeBaseDir,
  subdir,
  startServer,
  type TestServer,
} from "../helpers.js";

export interface McpToolResult {
  isError: boolean;
  text: string;
}

export interface HttpResult {
  status: number;
  body: Buffer;
  headers: Record<string, unknown>;
  bodyText: string;
}

export const ALPHA_PUBLIC_KEY = "PubKeyAlpha_0123456789-_";

export interface SecurityHarness {
  base: string;
  outside: string;
  server: TestServer;
  rootAlpha: string;
  rootReader: string;
  rootWriter: string;
  rootBeta: string;
  tokens: { alpha: string; reader: string; writer: string; beta: string };
  keyAlpha: string;
  tool(t: string, name: string, args: Record<string, unknown>): Promise<McpToolResult>;
  toolOk(t: string, name: string, args: Record<string, unknown>): Promise<Record<string, unknown>>;
  toolErr(t: string, name: string, args: Record<string, unknown>): Promise<string>;
  put(
    token: string,
    rel: string,
    body: Buffer | string,
    headers?: Record<string, string>,
  ): Promise<{ status: number; bodyText: string; headers: Record<string, unknown> }>;
  get(token: string, rel: string, headers?: Record<string, string>): Promise<HttpResult>;
  pub(path: string): Promise<HttpResult>;
  cleanup(): Promise<void>;
}

export async function setupSecurity(
  deniedGlobs: string[] = [".git/**", ".env", "private/**", "secrets/**"],
): Promise<SecurityHarness> {
  const base = makeBaseDir("security");
  const rootAlpha = subdir(base, "alpha");
  const rootReader = subdir(base, "reader");
  const rootWriter = subdir(base, "writer");
  const rootBeta = subdir(base, "beta");
  const outside = subdir(base, "outside");
  fs.writeFileSync(path.join(outside, "sentinel.txt"), "OUTSIDE-SENTINEL");

  const alphaRoot = buildRoot({
    name: "alpha",
    dir: rootAlpha,
    permissions: ["read", "create", "update", "delete"],
    publicKey: ALPHA_PUBLIC_KEY,
    deniedGlobs,
  });
  const readerRoot = buildRoot({ name: "reader", dir: rootReader, permissions: ["read"] });
  const writerRoot = buildRoot({
    name: "writer",
    dir: rootWriter,
    permissions: ["create", "update", "delete"],
  });

  const built = buildConfig([
    { name: "alpha", dir: rootAlpha },
    { name: "reader", dir: rootReader },
    { name: "writer", dir: rootWriter },
    { name: "beta", dir: rootBeta },
    { name: "outside", dir: outside },
  ]);
  built.config.roots[0] = alphaRoot.context;
  built.config.roots[1] = readerRoot.context;
  built.config.roots[2] = writerRoot.context;
  const betaToken = built.tokens.get("beta") ?? "";

  const server = await startServer(built.config);

  const harness: SecurityHarness = {
    base,
    outside,
    rootAlpha: fs.realpathSync(rootAlpha),
    rootReader: fs.realpathSync(rootReader),
    rootWriter: fs.realpathSync(rootWriter),
    rootBeta: fs.realpathSync(rootBeta),
    tokens: {
      alpha: alphaRoot.token,
      reader: readerRoot.token,
      writer: writerRoot.token,
      beta: betaToken,
    },
    keyAlpha: ALPHA_PUBLIC_KEY,
    server,
    async tool(t, name, args): Promise<McpToolResult> {
      const res = await mcpFetch(server.port, t, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name, arguments: args },
      });
      if (res.status !== 200) return { isError: true, text: `http:${res.status}` };
      const result = res.json?.result as
        { isError?: boolean; content?: { text?: string }[] } | undefined;
      return {
        isError: result?.isError === true,
        text: (result?.content ?? []).map((c) => c.text ?? "").join(""),
      };
    },
    async toolOk(t, name, args) {
      const res = await harness.tool(t, name, args);
      if (res.isError) {
        throw new Error(`expected ok: ${name} ${JSON.stringify(args)} -> ${res.text}`);
      }
      return JSON.parse(res.text) as Record<string, unknown>;
    },
    async toolErr(t, name, args) {
      const res = await harness.tool(t, name, args);
      if (!res.isError) {
        throw new Error(`expected error: ${name} ${JSON.stringify(args)} -> ${res.text}`);
      }
      return res.text;
    },
    async put(token, rel, body, headers = {}) {
      const data = Buffer.isBuffer(body) ? body : Buffer.from(body);
      // token "" means: send no Authorization header at all
      const authHeader = token === "" ? {} : { authorization: `Bearer ${token}` };
      const res = await rawRequest(server.port, {
        method: "PUT",
        path: `/files/${rel}`,
        headers: {
          ...authHeader,
          ...headers,
          "content-length": String(data.length),
        },
        chunks: [data],
      });
      return { status: res.status, bodyText: res.body.toString(), headers: res.headers };
    },
    async get(token, rel, extra = {}) {
      const res = await rawRequest(server.port, {
        method: "GET",
        path: `/files/${rel}`,
        headers: { authorization: `Bearer ${token}`, ...extra },
      });
      return {
        status: res.status,
        body: res.body,
        headers: res.headers,
        bodyText: res.body.toString(),
      };
    },
    async pub(p) {
      const res = await rawRequest(server.port, { method: "GET", path: p });
      return {
        status: res.status,
        body: res.body,
        headers: res.headers,
        bodyText: res.body.toString(),
      };
    },
    async cleanup() {
      await server.close();
      fs.rmSync(base, { recursive: true, force: true });
    },
  };
  return harness;
}
