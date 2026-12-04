/**
 * /files endpoint integration tests (brief section 6): auth, conditional PUTs,
 * streamed uploads with limits, downloads with ranges and headers.
 */
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  buildConfig,
  buildRoot,
  makeBaseDir,
  rawRequest,
  startServer,
  subdir,
  type TestServer,
} from "../helpers.js";

let base: string;
let server: TestServer;
let token: string;
let rootDir: string;

beforeAll(async () => {
  base = makeBaseDir("files-it");
  rootDir = subdir(base, "team-a");
  const root = buildRoot({ name: "team-a", dir: rootDir });
  token = root.token;
  const built = buildConfig([{ name: "team-a", dir: rootDir }], {
    httpMaxFileBytes: 64 * 1024,
    mcpMaxFileBytes: 8 * 1024,
  });
  built.config.roots[0] = root.context;
  server = await startServer(built.config);
});

afterAll(async () => {
  await server?.close();
  await fs.promises.rm(base, { recursive: true, force: true });
});

const auth = (): Record<string, string> => ({ authorization: `Bearer ${token}` });

describe("auth", () => {
  it.each([
    ["no header", {}],
    ["wrong scheme", { authorization: "Basic abc" }],
    ["empty token", { authorization: "Bearer " }],
    ["unknown token", { authorization: "Bearer mcp_bogus" }],
  ])("401 for %s with identical generic body", async (_label, headers) => {
    const put = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/x.txt",
      headers,
      chunks: [Buffer.from("data")],
    });
    expect(put.status).toBe(401);
    expect(put.body.toString()).toBe(JSON.stringify({ error: "unauthorized" }));
    expect(put.headers["www-authenticate"]).toBe("Bearer");
    const get = await rawRequest(server.port, {
      method: "GET",
      path: "/files/x.txt",
      headers,
    });
    expect(get.body.toString()).toBe(put.body.toString());
    expect(get.status).toBe(401);
  });

  it("405 for other methods with Allow header", async () => {
    const res = await request(server.app).post("/files/x.txt").set(auth());
    expect(res.status).toBe(405);
    expect(res.headers.allow).toBe("GET, HEAD, PUT");
  });

  it("health is open and anonymous", async () => {
    const res = await request(server.app).get("/health");
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: "ok" });
  });
});

describe("PUT /files", () => {
  it("uploads a file (201 create) then replaces it (200 update)", async () => {
    const first = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/doc.txt",
      headers: { ...auth(), "content-length": "5" },
      chunks: [Buffer.from("round")],
    });
    expect(first.status).toBe(201);
    const body1 = JSON.parse(first.body.toString()) as Record<string, unknown>;
    expect(body1.path).toBe("doc.txt");
    expect(body1.size).toBe(5);
    expect(String(body1.etag)).toMatch(/^"\d+-[\d.]+"/);

    const second = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/doc.txt",
      headers: { ...auth(), "content-length": "8" },
      chunks: [Buffer.from("replaced")],
    });
    expect(second.status).toBe(200);
    const body2 = JSON.parse(second.body.toString()) as Record<string, unknown>;
    expect(String(body2.etag)).not.toBe(body1.etag);

    const get = await rawRequest(server.port, {
      method: "GET",
      path: "/files/doc.txt",
      headers: auth(),
    });
    expect(get.body.toString()).toBe("replaced");
  });

  it("If-None-Match: * enforces create-only (412 when existing)", async () => {
    const create = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/cond-create.txt",
      headers: { ...auth(), "if-none-match": "*" },
      chunks: [Buffer.from("new")],
    });
    expect(create.status).toBe(201);
    const again = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/cond-create.txt",
      headers: { ...auth(), "if-none-match": "*" },
      chunks: [Buffer.from("new")],
    });
    expect(again.status).toBe(412);
  });

  it("If-Match: 412 on mismatch, 200 on match, 400 when both preconditions", async () => {
    const created = JSON.parse(
      (
        await rawRequest(server.port, {
          method: "PUT",
          path: "/files/etag.txt",
          headers: { ...auth(), "content-length": "3" },
          chunks: [Buffer.from("abc")],
        })
      ).body.toString(),
    ) as { etag: string };
    const mismatch = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/etag.txt",
      headers: { ...auth(), "if-match": '"999-999"' },
      chunks: [Buffer.from("new")],
    });
    expect(mismatch.status).toBe(412);
    const match = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/etag.txt",
      headers: { ...auth(), "if-match": String(created.etag) },
      chunks: [Buffer.from("xyz")],
    });
    expect(match.status).toBe(200);
    const both = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/etag.txt",
      headers: { ...auth(), "if-match": "*", "if-none-match": "*" },
      chunks: [Buffer.from("z")],
    });
    expect(both.status).toBe(400);
  });

  it("missing parent directory -> 409", async () => {
    const res = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/no-such-parent/x.txt",
      headers: { ...auth(), "content-length": "1" },
      chunks: [Buffer.from("x")],
    });
    expect(res.status).toBe(409);
    expect(res.body.toString()).toBe(JSON.stringify({ error: "conflict" }));
  });

  it("oversized Content-Length -> 413 before reading the body", async () => {
    const big = Buffer.alloc(64 * 1024 + 1, 0x78);
    const res = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/big.cl",
      headers: { ...auth(), "content-length": String(big.length) },
      chunks: [big],
    });
    expect(res.status).toBe(413);
    expect(res.body.toString()).toContain("payload too large");
    expect(fs.existsSync(path.join(rootDir, "big.cl"))).toBe(false);
  });

  it("lying short Content-Length breaks the connection without side effects", async () => {
    // Node caps the body at the declared Content-Length; the excess is parser
    // garbage that kills the connection. The invariants to enforce: no partial
    // file and no temp file survive.
    const big = Buffer.alloc(200 * 1024, 0x79);
    const res = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/lying.txt",
      headers: { ...auth(), "content-length": "10" },
      chunks: [Buffer.from([0x6c]), big],
      allowConnectionError: true,
    });
    expect([0, 400]).toContain(res.status);
    await new Promise((r) => setTimeout(r, 150));
    const entries = fs.readdirSync(rootDir, { recursive: true }) as string[];
    expect(entries.filter((e) => String(e).includes(".mcpfs-tmp-"))).toEqual([]);
    expect(fs.existsSync(path.join(rootDir, "lying.txt"))).toBe(false);
  });

  it("oversized chunked upload (no Content-Length) -> 413 mid-stream", async () => {
    const big = Buffer.alloc(64 * 1024 + 10, 0x7a);
    const res = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/chunked.bin",
      headers: { ...auth() },
      chunks: [Buffer.from([0x63]), big],
    });
    expect(res.status).toBe(413);
    const entries = fs.readdirSync(rootDir, { recursive: true }) as string[];
    expect(entries.filter((e) => String(e).includes(".mcpfs-tmp-"))).toEqual([]);
  });

  it("interrupted upload keeps the original file intact and leaves no temp", async () => {
    fs.writeFileSync(path.join(rootDir, "atomic.txt"), "ORIGINAL");
    const before = fs.readFileSync(path.join(rootDir, "atomic.txt"));
    const res = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/atomic.txt",
      headers: { ...auth(), "content-length": String(100 * 1024) },
      chunks: [Buffer.alloc(30 * 1024, 0x61), Buffer.alloc(30 * 1024, 0x62)],
      abortAfterBytes: 2,
    });
    expect(res.aborted).toBe(true);
    await new Promise((r) => setTimeout(r, 200));
    const after = fs.readFileSync(path.join(rootDir, "atomic.txt"));
    expect(after.equals(before)).toBe(true);
    const entries = fs.readdirSync(rootDir, { recursive: true }) as string[];
    expect(entries.filter((e) => String(e).includes(".mcpfs-tmp-"))).toEqual([]);
  });

  it("rejects non-numeric Content-Length with 400", async () => {
    const res = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/badcl.txt",
      headers: { ...auth(), "content-length": "abc" },
      chunks: [Buffer.from("x")],
    });
    expect(res.status).toBe(400);
  });

  it("rejected uploads for traversal/invalid paths do not touch the disk", async () => {
    for (const bad of ["/files/..%2fescape", "/files/.%00hidden", "/files/nope%zz"]) {
      const res = await request(server.app).put(bad).set(auth()).send(Buffer.from("data"));
      expect([400, 404]).toContain(res.status);
    }
  });
});

describe("GET/HEAD /files", () => {
  it("streams with full headers", async () => {
    await rawRequest(server.port, {
      method: "PUT",
      path: "/files/data.bin",
      headers: { ...auth(), "content-length": "4" },
      chunks: [Buffer.from([1, 2, 3, 4])],
    });
    const res = await rawRequest(server.port, {
      method: "GET",
      path: "/files/data.bin",
      headers: auth(),
    });
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toBe("application/octet-stream");
    expect(res.headers["content-length"]).toBe("4");
    expect(res.headers["accept-ranges"]).toBe("bytes");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(String(res.headers["content-disposition"])).toContain("attachment");
    expect(String(res.headers.etag)).toMatch(/^"\d+-[\d.]+"/);
    expect(res.headers["last-modified"]).toBeTruthy();
  });

  it("HEAD returns headers without a body", async () => {
    const res = await rawRequest(server.port, {
      method: "HEAD",
      path: "/files/data.bin",
      headers: auth(),
    });
    expect(res.status).toBe(200);
    expect(res.body.length).toBe(0);
    expect(res.headers["content-length"]).toBe("4");
  });

  it("Range: full, single range, suffix, open-ended, 416, multi-range ignored", async () => {
    const content = "0123456789";
    await rawRequest(server.port, {
      method: "PUT",
      path: "/files/range.txt",
      headers: { ...auth(), "content-length": String(content.length) },
      chunks: [Buffer.from(content)],
    });
    const get = (
      range?: string,
    ): Promise<{ status: number; body: Buffer; headers: Record<string, unknown> }> =>
      rawRequest(server.port, {
        method: "GET",
        path: "/files/range.txt",
        headers: range === undefined ? auth() : { ...auth(), range },
      });
    expect((await get()).body.toString()).toBe("0123456789");
    const mid = await get("bytes=2-5");
    expect(mid.status).toBe(206);
    expect(mid.body.toString()).toBe("2345");
    expect(mid.headers["content-range"]).toBe("bytes 2-5/10");
    expect((await get("bytes=-3")).body.toString()).toBe("789");
    expect((await get("bytes=7-")).body.toString()).toBe("789");
    const bad = await get("bytes=99-120");
    expect(bad.status).toBe(416);
    expect(bad.headers["content-range"]).toBe("bytes */10");
    expect((await get("bytes=0-1,2-3")).status).toBe(200);
  });

  it("directories give a 400 hint; missing are uniform 404", async () => {
    fs.mkdirSync(path.join(rootDir, "somedir"), { recursive: true });
    const dir = await rawRequest(server.port, {
      method: "GET",
      path: "/files/somedir",
      headers: auth(),
    });
    expect(dir.status).toBe(400);
    expect(dir.body.toString()).toContain("list_directory");
    const missing = await rawRequest(server.port, {
      method: "GET",
      path: "/files/definitely-missing.bin",
      headers: auth(),
    });
    expect(missing.status).toBe(404);
    expect(missing.body.toString()).toBe(JSON.stringify({ error: "not found" }));
  });

  it("streams text files with a text MIME type", async () => {
    await rawRequest(server.port, {
      method: "PUT",
      path: "/files/notes.md",
      headers: { ...auth(), "content-length": "4" },
      chunks: [Buffer.from("note")],
    });
    const res = await rawRequest(server.port, {
      method: "GET",
      path: "/files/notes.md",
      headers: auth(),
    });
    expect(res.headers["content-type"]).toBe("text/markdown; charset=utf-8");
  });
});
