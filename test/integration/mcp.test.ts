/**
 * MCP integration tests using the SDK's own client against the HTTP server
 * (brief section 12). Happy paths for all nine tools plus protocol behavior.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import {
  buildConfig,
  buildRoot,
  mcpFetch,
  makeBaseDir,
  subdir,
  startServer,
  rawRequest,
  type TestServer,
} from "../helpers.js";

let base: string;
let server: TestServer;
let token: string;
let client: Client;

beforeAll(async () => {
  base = makeBaseDir("mcp-it");
  const rootDir = subdir(base, "team-a");
  fs.mkdirSync(path.join(rootDir, "docs"), { recursive: true });
  const root = buildRoot({ name: "team-a", dir: rootDir });
  token = root.token;
  const built = buildConfig([{ name: "team-a", dir: rootDir }]);
  built.config.roots[0] = root.context;
  server = await startServer(built.config);
  client = new Client({ name: "test-client", version: "1.0.0" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${server.baseUrl}/mcp`), {
      requestInit: { headers: { authorization: `Bearer ${token}` } },
    }),
  );
});

afterAll(async () => {
  await client?.close();
  await server?.close();
  await fs.promises.rm(base, { recursive: true, force: true });
});

import fs from "node:fs";
import path from "node:path";

const call = async (
  name: string,
  args: Record<string, unknown>,
): Promise<{ isError?: boolean; text: string }> => {
  const res = await client.callTool({ name, arguments: args });
  const content = (res.content as { type: string; text?: string }[] | undefined) ?? [];
  return { isError: res.isError === true, text: content.map((c) => c.text ?? "").join("") };
};

const parse = async (
  name: string,
  args: Record<string, unknown>,
): Promise<Record<string, unknown>> => {
  const res = await call(name, args);
  expect(res.isError, `${name} ${JSON.stringify(args)} -> ${res.text}`).toBeFalsy();
  return JSON.parse(res.text) as Record<string, unknown>;
};

const expectError = async (
  name: string,
  args: Record<string, unknown>,
  contains?: string,
): Promise<string> => {
  const res = await call(name, args);
  expect(res.isError, `${name} should error, got: ${res.text}`).toBe(true);
  if (contains) {
    expect(res.text).toContain(contains);
  }
  return res.text;
};

describe("tools/list", () => {
  it("exposes all nine tools with descriptions", async () => {
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(
      [
        "copy",
        "create_directory",
        "create_file",
        "delete",
        "list_directory",
        "move",
        "read_file",
        "stat",
        "update_file",
      ].sort(),
    );
    for (const tool of tools) {
      expect(tool.description?.length ?? 0).toBeGreaterThan(20);
    }
  });

  it("401s unauthenticated requests with a generic body before the MCP layer", async () => {
    const noHeader = await mcpFetch(server.port, undefined, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
      params: {},
    });
    const unknownToken = await mcpFetch(server.port, "mcp_wrong", {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
      params: {},
    });
    expect(noHeader.status).toBe(401);
    expect(unknownToken.status).toBe(401);
    expect(noHeader.text).toBe(unknownToken.text); // identical bodies
    expect(noHeader.text).toContain("unauthorized");
  });

  it("advertises the /files endpoint in instructions and create_file description", async () => {
    const instructions = client.getInstructions() ?? "";
    expect(instructions).toContain("PUT http://127.0.0.1/files/<path>");
    expect(instructions).toContain("GET/HEAD http://127.0.0.1/files/<path>");
    const { tools } = await client.listTools();
    const create = tools.find((t) => t.name === "create_file");
    expect(create?.description).toContain("PUT http://127.0.0.1/files/<path>");
    expect(create?.description).toContain("same Bearer token");
  });
});

describe("create / stat / read / update / delete round trip", () => {
  it("runs the full lifecycle with etag conflict detection", async () => {
    const created = await parse("create_file", {
      path: "docs/roundtrip.txt",
      content: "hello world",
    });
    expect(created).toEqual({ path: "docs/roundtrip.txt", size: 11 });

    const stat = await parse("stat", { path: "docs/roundtrip.txt" });
    expect(stat.type).toBe("file");
    expect(stat.size).toBe(11);
    expect(stat.etag).toMatch(/^"\d+[-.0-9]+\"$|^\"\d+-[\d.]+\"$/);
    expect(stat.mimeType).toBe("text/plain; charset=utf-8");

    const dirStat = await parse("stat", { path: "docs" });
    expect(dirStat.type).toBe("directory");
    expect(dirStat.etag).toBeUndefined();

    const read = await parse("read_file", { path: "docs/roundtrip.txt" });
    expect(read.content).toBe("hello world");
    expect(read.encoding).toBe("utf8");
    expect(read.etag).toBe(stat.etag);

    const updated = await parse("update_file", {
      path: "docs/roundtrip.txt",
      content: "HELLO",
      expectedEtag: stat.etag,
    });
    expect(updated.size).toBe(5);

    const conflict = await expectError("update_file", {
      path: "docs/roundtrip.txt",
      content: "again",
      expectedEtag: String(stat.etag),
    });
    expect(conflict).toContain("conflict");

    await parse("delete", { path: "docs/roundtrip.txt" });
    const after = await call("stat", { path: "docs/roundtrip.txt" });
    expect(after.isError).toBe(true);
    expect(after.text).toContain("not found");
  });

  it("read_file rejects invalid UTF-8 and suggests base64", async () => {
    await call("create_directory", { path: "bin" });
    const bytes = Buffer.from([0xff, 0xfe, 0x00, 0x01]);
    await parse("create_file", {
      path: "bin/bad.bin",
      content: bytes.toString("base64"),
      encoding: "base64",
    });
    const err = await expectError("read_file", { path: "bin/bad.bin" });
    expect(err).toContain("base64");
    const asB64 = await parse("read_file", { path: "bin/bad.bin", encoding: "base64" });
    expect(asB64.encoding).toBe("base64");
    await call("delete", { path: "bin", recursive: true });
  });
});

describe("list_directory", () => {
  it("lists entries, supports truncation and recursion", async () => {
    await parse("create_directory", { path: "many" });
    for (const name of ["e1.txt", "e2.txt", "e3.txt"]) {
      await parse("create_file", { path: `many/${name}`, content: "x" });
    }
    const root = await parse("list_directory", { path: "" });
    expect(root.truncated).toBe(false);
    const docs = (root.entries as Record<string, unknown>[]).find((e) => e.name === "docs");
    expect(docs?.type).toBe("directory");

    const few = await parse("list_directory", { path: "many", maxEntries: 2 });
    expect(few.entries).toHaveLength(2);
    expect(few.truncated).toBe(true);

    const recursive = await parse("list_directory", { path: "", recursive: true });
    const paths = (recursive.entries as { path: string }[]).map((e) => e.path);
    expect(paths).toContain("many/e3.txt");

    await parse("create_file", { path: "justfile.txt", content: "1" });
    await expectError("list_directory", { path: "justfile.txt" });
    await parse("delete", { path: "many", recursive: true });
    await parse("delete", { path: "justfile.txt" });
  });
});

describe("directories and delete semantics", () => {
  it("create_directory requires parents or creates them, idempotent with parents=true", async () => {
    await expectError("create_directory", { path: "nested/a/b/c" });
    await parse("create_directory", { path: "nested/a/b/c", parents: true });
    await parse("create_directory", { path: "nested/a/b/c", parents: true });
    const again = await call("create_directory", { path: "nested/a/b/c" });
    expect(again.text).toContain("already exists");
    await parse("delete", { path: "nested", recursive: true });
  });

  it("delete refuses non-empty directories without the flag", async () => {
    await parse("create_directory", { path: "tree" });
    await parse("create_directory", { path: "tree/sub" });
    await parse("create_file", { path: "tree/sub/x.txt", content: "1" });
    const refused = await expectError("delete", { path: "tree" });
    expect(refused).toContain("not empty");
    await parse("delete", { path: "tree", recursive: true });
    await expectError("stat", { path: "tree" });
  });
});

describe("move and copy", () => {
  it("moves files and directories with overwrite rules", async () => {
    await parse("create_file", { path: "mv-src.txt", content: "data" });
    await parse("move", { from: "mv-src.txt", to: "mv-dst.txt" });
    await expectError("stat", { path: "mv-src.txt" });
    await expectError("move", { from: "mv-dst.txt", to: "mv-dst.txt" });
    await parse("create_file", { path: "other.txt", content: "new" });
    await parse("move", { from: "other.txt", to: "mv-dst.txt", overwrite: true });
    expect((await parse("stat", { path: "mv-dst.txt" })).size).toBe(3);
    await parse("create_directory", { path: "mdir" });
    await parse("create_file", { path: "mdir/in.txt", content: "1" });
    await parse("move", { from: "mdir", to: "mdir2" });
    expect((await parse("stat", { path: "mdir2/in.txt" })).size).toBe(1);
    await expectError("move", { from: "mdir2", to: "mdir2/inner" });
    await expectError("move", { from: "mdir2", to: "mdir2" });
    await parse("delete", { path: "mdir2", recursive: true });
    await parse("delete", { path: "mv-dst.txt" });
  });

  it("copies files/directories; directory copies need recursive=true", async () => {
    await parse("create_file", { path: "cp-src.txt", content: "ABCDEF" });
    await parse("copy", { from: "cp-src.txt", to: "cp-dst.txt" });
    expect((await parse("read_file", { path: "cp-dst.txt" })).content).toBe("ABCDEF");
    await expectError("copy", { from: "cp-src.txt", to: "cp-dst.txt" });
    await parse("copy", { from: "cp-src.txt", to: "cp-dst.txt", overwrite: true });
    await parse("create_directory", { path: "cpdir" });
    await parse("create_file", { path: "cpdir/in.txt", content: "1" });
    await expectError("copy", { from: "cpdir", to: "cpdir2" });
    await parse("copy", { from: "cpdir", to: "cpdir2", recursive: true });
    expect((await parse("stat", { path: "cpdir2/in.txt" })).size).toBe(1);
    await expectError("copy", { from: "cpdir", to: "cpdir2", recursive: true });
    await parse("delete", { path: "cpdir", recursive: true });
    await parse("delete", { path: "cpdir2", recursive: true });
    await parse("delete", { path: "cp-src.txt" });
    await parse("delete", { path: "cp-dst.txt" });
  });
});

describe("size limits (MCP)", () => {
  it("create_file at exactly the limit succeeds, one byte over fails with the PUT hint", async () => {
    const limit = server.config.limits.mcpMaxFileBytes;
    const exactly = "a".repeat(limit);
    await parse("create_file", { path: "limit-ok.txt", content: exactly });
    const over = await call("create_file", {
      path: "limit-over.txt",
      content: `${exactly}!`,
    });
    expect(over.isError).toBe(true);
    expect(over.text).toContain(`PUT ${server.config.server.publicBaseUrl}/files/limit-over.txt`);
    await parse("delete", { path: "limit-ok.txt" });
  });

  it("read_file over the limit errors and names the GET endpoint", async () => {
    const big = Buffer.alloc(server.config.limits.mcpMaxFileBytes + 1, 0x62);
    const put = await rawRequest(server.port, {
      method: "PUT",
      path: "/files/big.bin",
      headers: {
        authorization: `Bearer ${token}`,
        "content-length": String(big.length),
      },
      chunks: [big],
    });
    expect(put.status).toBe(201);
    const err = await expectError("read_file", { path: "big.bin" });
    expect(err).toContain(`GET ${server.config.server.publicBaseUrl}/files/big.bin`);
    expect(err).toContain("limit");
    await call("delete", { path: "big.bin" });
  });

  it("the base64 limit is measured on decoded bytes", async () => {
    const limit = server.config.limits.mcpMaxFileBytes;
    // decoded bytes one past the limit, sent as base64
    const res = await call("create_file", {
      path: "b64-over.bin",
      content: Buffer.alloc(limit + 1, 0x62).toString("base64"),
      encoding: "base64",
    });
    expect(res.isError).toBe(true);
    expect(res.text).toContain("limit");
    // decoded exactly at the limit succeeds
    const ok = await call("create_file", {
      path: "b64-ok.bin",
      content: Buffer.alloc(limit, 0x62).toString("base64"),
      encoding: "base64",
    });
    expect(ok.isError).toBe(false);
    await parse("delete", { path: "b64-ok.bin", recursive: true });
  });
});

describe("binary content", () => {
  it("round-trips exact bytes through base64", async () => {
    const png = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
      "base64",
    );
    await parse("create_file", {
      path: "img.png",
      content: png.toString("base64"),
      encoding: "base64",
    });
    const read = await parse("read_file", { path: "img.png", encoding: "base64" });
    expect(Buffer.from(String(read.content), "base64").equals(png)).toBe(true);
    expect((await parse("stat", { path: "img.png" })).mimeType).toBe("image/png");
    await parse("delete", { path: "img.png" });
  });
});

describe("path validation over the wire", () => {
  it.each(["../x", "a/../../x", "..\\x", "C:\\x", "a\u0000b", `${"a".repeat(1025)}`])(
    "rejects invalid path %j",
    async (bad) => {
      const res = await call("stat", { path: bad });
      expect(res.isError).toBe(true);
      expect(res.text).toContain("invalid path");
    },
  );
});

describe("stateless transport", () => {
  it("serves standalone stateless POSTs without session ids", async () => {
    const r = await mcpFetch(server.port, token, {
      jsonrpc: "2.0",
      id: 7,
      method: "tools/list",
      params: {},
    });
    expect(r.status).toBe(200);
    expect((r.json?.result as { tools: unknown[] }).tools.length).toBe(9);
  });

  it("GET /mcp and DELETE /mcp are 405", async () => {
    const get = await fetch(`${server.baseUrl}/mcp`, {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(get.status).toBe(405);
    const del = await fetch(`${server.baseUrl}/mcp`, {
      method: "DELETE",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(del.status).toBe(405);
  });
});
