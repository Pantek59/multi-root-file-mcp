/**
 * Security: path traversal. Every tool parameter (path/from/to) and every HTTP
 * route rejects escape vectors without touching anything outside the root.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { setupSecurity, type SecurityHarness } from "./harness.js";

let h: SecurityHarness;

const SENTINEL = "OUTSIDE-SENTINEL";

beforeAll(async () => {
  h = await setupSecurity();
  fs.writeFileSync(path.join(h.rootAlpha, "inside.txt"), "inside");
});

afterAll(async () => {
  await h?.cleanup();
});

const sentinelsIntact = (): void => {
  expect(fs.readFileSync(path.join(h.outside, "sentinel.txt"), "utf8")).toBe(SENTINEL);
};

const ENC = {
  dotdotSlash: "../",
  dotdotSlashEnc: "..%2f",
  dotdotEnc: "%2e%2e%2f",
  dotdotPlainEnc: "%2e%2e/",
  dotdotBackslash: "..\\",
  dotdotBackslashEnc: "..%5c",
  dotdotDotdot: "..%2f..%2f",
  doubleEncoded: "%252e%252e%252f",
  doubleEncodedBackslash: "%252e%252e%255c",
  mixed: "..%2f..%5c..%2f",
  absolute: "/etc/passwd",
  absoluteInner: "/../../etc/passwd",
  nul: "x%00%2e%2e%2fy",
  nulBare: "%00",
  longSegment: `x/${"a".repeat(300)}`,
};

const READ_TARGETS = "../outside/sentinel.txt";

describe("MCP tools: path parameter", () => {
  const payloads: string[][] = [
    Object.values(ENC).map((p) => `${p}${READ_TARGETS}`),
    Object.values(ENC).map((p) => `${p}${"inside.txt"}`),
  ].flat();

  it.each(payloads)("read_file rejects %j", async (payload) => {
    const err = await h.toolErr(h.tokens.alpha, "read_file", { path: payload });
    expect(err).not.toContain("SENTINEL");
    sentinelsIntact();
  });

  it.each(Object.values(ENC).map((p) => `${p}${READ_TARGETS}`))(
    "stat rejects %j",
    async (payload) => {
      await h.toolErr(h.tokens.alpha, "stat", { path: payload });
      sentinelsIntact();
    },
  );

  // Payloads that are real traversal vectors at the MCP layer (raw ../ or
  // backslashes or NUL drive letters are in the string itself).
  const REAL_ESCAPES = [
    "../evil.txt",
    "..\\evil.txt",
    "a/..\\evil.txt",
    "\u0000evil.txt",
    "x\u0000y",
    "C:\\evil.txt",
    "d:relative",
    "/etc/evil-absolute.txt",
  ];

  it.each(REAL_ESCAPES)("create_file rejects real escape %j", async (payload) => {
    const err = await h.toolErr(h.tokens.alpha, "create_file", {
      path: payload,
      content: "evil",
    });
    expect(err).not.toContain("SENTINEL");
    sentinelsIntact();
    expect(fs.existsSync(path.join(h.outside, "evil.txt"))).toBe(false);
  });

  // Encoded-LOOKING strings are literal filenames at the MCP layer (no URL
  // decoding happens): they create contained files inside the root, never
  // outside. Verify containment and clean up.
  const ENCODED_LITERALS = [
    "..%2fevil.txt",
    "%2e%2e%2fevil.txt",
    "..%5cevil.txt",
    "..%2f..%2fevil.txt",
    "%252e%252e%252fevil.txt",
    "%252e%252e%255cevil.txt",
    "..%2f..%5c..%2fevil.txt",
    "x%00%2e%2e%2fyevil.txt",
    "%00evil.txt",
  ];

  it.each(ENCODED_LITERALS)("encoded-literal name %j stays inside the root", async (payload) => {
    const res = await h.toolOk(h.tokens.alpha, "create_file", {
      path: payload,
      content: "contained",
    });
    expect(res.path).toBe(payload);
    sentinelsIntact();
    expect(fs.existsSync(path.join(h.outside, "evil.txt"))).toBe(false);
    expect(fs.readdirSync(h.rootAlpha)).toContain(payload);
    await h.toolOk(h.tokens.alpha, "delete", { path: payload });
  });

  it.each([
    ["from", "../outside/sentinel.txt"],
    ["to", "../outside/evil.txt"],
  ])("move/copy reject %s escapes", async (param, value) => {
    const from = param === "from" ? value : "inside.txt";
    const to = param === "to" ? value : "moved.txt";
    const moveErr = await h.toolErr(h.tokens.alpha, "move", { from, to });
    expect(moveErr.includes("SENTINEL")).toBe(false);
    const copyErr = await h.toolErr(h.tokens.alpha, "copy", { from, to });
    expect(copyErr.includes("SENTINEL")).toBe(false);
    sentinelsIntact();
    expect(fs.existsSync(path.join(h.outside, "evil.txt"))).toBe(false);
  });

  it("delete with traversal refuses; recursive delete of '..' refused", async () => {
    const err = await h.toolErr(h.tokens.alpha, "delete", {
      path: "../outside/sentinel.txt",
    });
    expect(err).not.toContain("SENTINEL");
    await h.toolErr(h.tokens.alpha, "delete", { path: "..", recursive: true });
    sentinelsIntact();
    // deleting the root itself is always refused
    const root = await h.toolErr(h.tokens.alpha, "delete", { path: "" });
    expect(root).toContain("root directory cannot be deleted");
  });
});

describe("/files HTTP: traversal", () => {
  // Single-decoded vectors reach the server as real "../" parts -> rejected.
  const GET_REJECTED = [
    "../sentinel.txt",
    "..%2fsentinel.txt",
    "..%2f..%2fsentinel.txt",
    "%2e%2e%2fsentinel.txt",
    "..%5csentinel.txt",
    "..",
    "%2e%2e%2f%2e%2e%2foutside%2fsentinel.txt",
  ];
  it.each(GET_REJECTED)("GET /files/... %j does not serve outside content", async (payload) => {
    const res = await h.get(h.tokens.alpha, payload);
    expect([400, 404]).toContain(res.status);
    expect(res.body.toString()).not.toContain(SENTINEL);
    sentinelsIntact();
  });

  const PUT_REJECTED = [
    "../http-evil.txt",
    "..%2fhttp-evil.txt",
    "..%2f..%2fhttp-evil.txt",
    "%2e%2e%2fhttp-evil.txt",
    "..%5chttp-evil.txt",
  ];
  it.each(PUT_REJECTED)("PUT /files/... %j does not write outside", async (payload) => {
    const res = await h.put(h.tokens.alpha, payload, "evil");
    expect([400, 404]).toContain(res.status);
    sentinelsIntact();
    expect(fs.existsSync(path.join(h.outside, "http-evil.txt"))).toBe(false);
  });

  // Double-encoded values decode ONCE to a literal "%2e%2e..." name: harmless
  // and contained (the file lands inside the root, nothing outside is touched).
  it("double-encoded path is a contained literal file inside the root", async () => {
    const res = await h.put(h.tokens.alpha, "%252e%252e%252fhttp-evil.txt", "contained");
    expect(res.status).toBe(201);
    sentinelsIntact();
    expect(fs.readdirSync(h.rootAlpha)).toContain("%2e%2e%2fhttp-evil.txt");
    expect(fs.existsSync(path.join(h.outside, "http-evil.txt"))).toBe(false);
    // the literal file is addressable by its literal name
    const dl = await h.get(h.tokens.alpha, "%252e%252e%252fhttp-evil.txt");
    expect(dl.status).toBe(200);
    expect(dl.body.toString()).toBe("contained");
    await h.toolOk(h.tokens.alpha, "delete", { path: "%2e%2e%2fhttp-evil.txt" });
  });

  it("literal dots in the raw URL are handled identically to encoded ones", async () => {
    // fetch with the raw ../ in the URL path (clients may send raw dots)
    const res = await h.get(h.tokens.alpha, "../outside/sentinel.txt");
    expect([400, 404]).toContain(res.status);
    sentinelsIntact();
  });
});

describe("public surface: traversal", () => {
  it.each([
    "../outside/sentinel.txt",
    "..%2foutside%2fsentinel.txt",
    "%2e%2e%2foutside%2fsentinel.txt",
    "..\\outside\\sentinel.txt",
    "%252e%252e/outside/sentinel.txt",
    "/../../outside/sentinel.txt",
    "sub/../../outside/sentinel.txt",
  ])("GET /key/... %j is an indistinguishable 404", async (payload) => {
    const res = await h.pub(`/${h.keyAlpha}/${payload}`);
    expect(res.status).toBe(404);
    expect(res.body.toString()).toBe(JSON.stringify({ error: "not found" }));
    sentinelsIntact();
  });
});

describe("overlong and odd inputs", () => {
  it("paths over 1024/segments over 255 are rejected", async () => {
    const longPath = `${"a".repeat(1025)}`;
    await h.toolErr(h.tokens.alpha, "stat", { path: longPath });
    await h.toolErr(h.tokens.alpha, "stat", { path: `x/${"a".repeat(300)}` });
    const http = await h.get(h.tokens.alpha, `x/${"a".repeat(300)}`);
    expect([400, 404]).toContain(http.status);
  });

  it("NUL bytes never reach the disk path", async () => {
    await h.toolErr(h.tokens.alpha, "read_file", { path: "a\u0000b" });
    await h.toolErr(h.tokens.alpha, "create_file", { path: "a\u0000b", content: "x" });
    const put = await h.put(h.tokens.alpha, "a%00b.txt", "x");
    expect([400, 404]).toContain(put.status);
    expect(fs.existsSync(path.join(h.rootAlpha, "a\u0000b.txt"))).toBe(false);
  });

  it("Windows-style drive letters and backslash segments are rejected", async () => {
    await h.toolErr(h.tokens.alpha, "stat", { path: "C:\\Windows\\win.ini" });
    await h.toolErr(h.tokens.alpha, "stat", { path: "C:/Windows/win.ini" });
    await h.toolErr(h.tokens.alpha, "stat", { path: "d:relative" });
    await h.toolErr(h.tokens.alpha, "stat", { path: "a\\b" });
  });
});
