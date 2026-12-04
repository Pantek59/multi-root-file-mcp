/**
 * Security: limits and integrity. Concurrent create races (exactly one
 * winner), binary round trips (HTTP + MCP), the 10 MB acceptance flow, copy
 * size caps, and conflict detection across both surfaces.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  buildConfig,
  buildRoot,
  makeBaseDir,
  mcpFetch,
  rawRequest,
  startServer,
  subdir,
  type TestServer,
} from "../helpers.js";
import { setupSecurity, type SecurityHarness } from "./harness.js";

let h: SecurityHarness;
let big: TestServer;
let bigToken: string;
let bigBaseDir: string;
const PNG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

function bigRootDir(): string {
  return path.join(bigBaseDir, "team-a");
}

beforeAll(async () => {
  h = await setupSecurity();

  // Dedicated server with the DEFAULT limits for the 10MB acceptance flow.
  bigBaseDir = makeBaseDir("limits");
  const dir = subdir(bigBaseDir, "team-a");
  const root = buildRoot({ name: "team-a", dir });
  bigToken = root.token;
  const built = buildConfig([{ name: "team-a", dir }]);
  built.config.roots[0] = root.context;
  big = await startServer(built.config);
});

afterAll(async () => {
  await h?.cleanup();
  if (big !== undefined) await big.close();
  if (bigBaseDir !== undefined) {
    fs.rmSync(bigBaseDir, { recursive: true, force: true });
  }
});

describe("concurrent create_file: exactly one winner", () => {
  it("10 parallel creates on the same path -> one ok, nine AlreadyExists", async () => {
    await h.toolOk(h.tokens.alpha, "create_directory", { path: "race-dir" });
    const results = await Promise.all(
      Array.from({ length: 10 }, () =>
        h.tool(h.tokens.alpha, "create_file", {
          path: "race-dir/contested.txt",
          content: "racer",
        }),
      ),
    );
    const winners = results.filter((r) => !r.isError);
    const losers = results.filter((r) => r.isError && r.text.includes("already exists"));
    expect(winners).toHaveLength(1);
    expect(losers).toHaveLength(9);
    const files = fs.readdirSync(path.join(h.rootAlpha, "race-dir"));
    expect(files.filter((f) => f.startsWith(".mcpfs-tmp-"))).toEqual([]);
    expect(files).toContain("contested.txt");
  });
});

describe("binary integrity across surfaces", () => {
  it("MCP base64 write -> HTTP GET byte-identical (PNG); HTTP PUT -> MCP read identical", async () => {
    const bytes = Buffer.from(PNG_BASE64, "base64");
    await h.toolOk(h.tokens.alpha, "create_file", {
      path: "pixel.png",
      content: PNG_BASE64,
      encoding: "base64",
    });
    const res = await h.get(h.tokens.alpha, "pixel.png");
    expect(res.status).toBe(200);
    expect(Buffer.from(res.body).equals(bytes)).toBe(true);

    const round2 = Buffer.from([0, 255, 3, 128, 1, 0]);
    const put = await h.put(h.tokens.alpha, "binary.bin", round2, {
      "content-type": "application/octet-stream",
    });
    expect(put.status).toBe(201);
    const read = await h.toolOk(h.tokens.alpha, "read_file", {
      path: "binary.bin",
      encoding: "base64",
    });
    expect(Buffer.from(String(read.content), "base64").equals(round2)).toBe(true);
  });
});

describe("10 MB binary upload/download (acceptance)", () => {
  it("PUT 10MB streamed via /files, GET byte-identical, MCP refuses it naming the endpoint", async () => {
    const mb = Buffer.alloc(1024 * 1024, 0x35);
    const tail = Buffer.alloc(10485760 - 9 * mb.length, 0x36);
    const body = Buffer.concat([mb, mb, mb, mb, mb, mb, mb, mb, mb, tail]);
    expect(body.length).toBe(10 * 1024 * 1024);
    const srcFile = path.join(bigRootDir(), "ten-meg-src.bin");
    const dlFile = path.join(bigRootDir(), "ten-meg-dl.bin");
    fs.writeFileSync(srcFile, body);

    // Acceptance flow: streamed PUT (curl -T equivalent), streamed GET.
    const put = await rawRequest(big.port, {
      method: "PUT",
      path: "/files/ten-meg.bin",
      headers: {
        authorization: `Bearer ${bigToken}`,
        "content-length": String(body.length),
        "content-type": "application/octet-stream",
      },
      chunks: [srcFile.length ? fs.readFileSync(srcFile) : body],
    });
    expect(put.status).toBe(201);
    expect((JSON.parse(put.body.toString()) as { size: number }).size).toBe(body.length);

    const get = await rawRequest(big.port, {
      method: "GET",
      path: "/files/ten-meg.bin",
      headers: { authorization: `Bearer ${bigToken}` },
    });
    expect(get.status).toBe(200);
    expect(get.body.equals(body)).toBe(true);
    fs.rmSync(dlFile, { force: true });

    const mcp = await mcpFetch(big.port, bigToken, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "ten-meg.bin" } },
    });
    const result = mcp.json?.result as
      { isError?: boolean; content?: { text?: string }[] } | undefined;
    expect(result?.isError).toBe(true);
    expect((result?.content ?? []).map((c) => c.text).join("")).toContain("files/ten-meg.bin");
  });

  it("curl -T upload and -o download round trip a small binary via curl binary", async () => {
    const srcFile = path.join(bigRootDir(), "curl-src.bin");
    const dlFile = path.join(bigRootDir(), "curl-dl.bin");
    fs.writeFileSync(srcFile, Buffer.from([0, 1, 2, 0xff, 3, 200, 9]));
    // execFile (async) only: a synchronous spawn would block the event loop of
    // the in-process test server.
    const { execFile } = await import("node:child_process");
    const { promisify } = await import("node:util");
    const run = promisify(execFile);
    await run(
      "curl",
      [
        "-sS",
        "-T",
        srcFile,
        "-H",
        `authorization: Bearer ${bigToken}`,
        `${big.baseUrl}/files/curl.bin`,
      ],
      { timeout: 30_000 },
    );
    await run(
      "curl",
      [
        "-sS",
        "-o",
        dlFile,
        "-f",
        "-H",
        `authorization: Bearer ${bigToken}`,
        `${big.baseUrl}/files/curl.bin`,
      ],
      { timeout: 30_000 },
    );
    expect(fs.readFileSync(dlFile).equals(fs.readFileSync(srcFile))).toBe(true);
    fs.rmSync(dlFile, { force: true });
    fs.rmSync(srcFile, { force: true });
  });
});

describe("copy size cap (httpMaxFileBytes x 10)", () => {
  it("directory copy beyond the cap fails with TooLarge and writes nothing", async () => {
    const base = makeBaseDir("copycap");
    const dir = subdir(base, "team-a");
    const root = buildRoot({ name: "team-a", dir });
    const built = buildConfig([{ name: "team-a", dir }], { httpMaxFileBytes: 1024 });
    built.config.roots[0] = root.context;
    const server = await startServer(built.config);
    try {
      // via MCP: copyTotalCap = 1024*10 = 10240; write 11 x 1025 bytes = 11275
      const bigContent = "x".repeat(1025);
      fs.mkdirSync(path.join(dir, "capdir"), { recursive: true });
      for (let i = 0; i < 11; i++) {
        fs.writeFileSync(path.join(dir, "capdir", `f${i}.txt`), bigContent);
      }
      const res = await mcpFetch(server.port, root.token, {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "copy",
          arguments: { from: "capdir", to: "capdst", recursive: true },
        },
      });
      const result = res.json?.result as
        { isError?: boolean; content?: { text?: string }[] } | undefined;
      expect(result?.isError).toBe(true);
      expect((result?.content ?? []).map((c) => c.text).join("")).toContain("total size cap");
      expect(fs.existsSync(path.join(dir, "capdst"))).toBe(false);
    } finally {
      await server.close();
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
});

describe("conflict detection (expectedEtag)", () => {
  it("update_file with a stale etag conflicts and keeps the current content", async () => {
    await h.toolOk(h.tokens.alpha, "create_file", { path: "conflict.txt", content: "v1" });
    const stat = await h.toolOk(h.tokens.alpha, "stat", { path: "conflict.txt" });
    await h.toolOk(h.tokens.alpha, "update_file", {
      path: "conflict.txt",
      content: "v2",
      expectedEtag: stat.etag,
    });
    const v2stat = await h.toolOk(h.tokens.alpha, "stat", { path: "conflict.txt" });
    await h.toolOk(h.tokens.alpha, "update_file", { path: "conflict.txt", content: "v3" });
    const err = await h.toolErr(h.tokens.alpha, "update_file", {
      path: "conflict.txt",
      content: "v4",
      expectedEtag: v2stat.etag,
    });
    expect(err).toContain("conflict");
    const read = await h.toolOk(h.tokens.alpha, "read_file", { path: "conflict.txt" });
    expect(read.content).toBe("v3");
  });
});
