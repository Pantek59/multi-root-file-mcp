/**
 * Public read-only file server integration tests (brief section 7).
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
  tokenPair,
  type TestServer,
} from "../helpers.js";

let base: string;
let server: TestServer;
let tokenA: string;
let keyA: string;
let keyB: string; // root-b key (isolation)
let tokenB: string;

beforeAll(async () => {
  base = makeBaseDir("public-it");
  const dirA = subdir(base, "team-a");
  const dirB = subdir(base, "team-b");
  fs.writeFileSync(path.join(dirA, "hello.txt"), "hello public");
  fs.writeFileSync(path.join(dirA, "page.html"), "<html><body>p</body></html>");
  const sub = path.join(dirA, "sub");
  fs.mkdirSync(sub, { recursive: true });
  fs.writeFileSync(path.join(sub, "index.html"), "<html>sub-index</html>");
  fs.mkdirSync(path.join(dirA, "empty-dir"));
  fs.writeFileSync(path.join(dirA, ".env"), "SECRET"); // no deniedGlobs here; root-b isolation only

  const rootA = buildRoot({
    name: "team-a",
    dir: dirA,
    publicKey: "AAAAAAAAAAAAAAAAAAAAAAAA",
    publicAlias: "team-a",
  });
  const rootB = buildRoot({ name: "team-b", dir: dirB, publicKey: "BBBBBBBBBBBBBBBBBBBBBBBB" });
  keyA = "AAAAAAAAAAAAAAAAAAAAAAAA";
  keyB = "BBBBBBBBBBBBBBBBBBBBBBBB";
  tokenA = rootA.token;
  tokenB = rootB.token;
  const built = buildConfig([
    { name: "team-a", dir: dirA, publicKey: keyA },
    { name: "team-b", dir: dirB, publicKey: keyB },
  ]);
  built.config.roots[0] = rootA.context;
  built.config.roots[1] = rootB.context;
  built.tokens.set("team-a", tokenA);
  built.tokens.set("team-b", tokenB);
  server = await startServer(built.config);
});

afterAll(async () => {
  await server?.close();
  await fs.promises.rm(base, { recursive: true, force: true });
});
void tokenB;
void tokenPair;

describe("serving", () => {
  it("serves a file with the required headers", async () => {
    const res = await request(server.app).get(`/${keyA}/hello.txt`);
    expect(res.status).toBe(200);
    expect(res.text).toBe("hello public");
    expect(res.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["content-security-policy"]).toBe("sandbox");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.headers["cache-control"]).toBe("private, max-age=0, must-revalidate");
    expect(res.headers.etag).toMatch(/^"\d+-[\d.]+"/);
    expect(res.headers["last-modified"]).toBeTruthy();
    expect(res.headers["accept-ranges"]).toBe("bytes");
  });

  it("serves index.html for directories, redirects non-slash forms, 404 without index", async () => {
    const slashed = await request(server.app).get(`/${keyA}/sub/`);
    expect(slashed.status).toBe(200);
    expect(slashed.text).toBe("<html>sub-index</html>");
    const unslashed = await request(server.app).get(`/${keyA}/sub`);
    expect(unslashed.status).toBe(301);
    expect(unslashed.headers.location).toBe(`/${keyA}/sub/`);
    const rootIndex = await request(server.app).get(`/${keyA}/`);
    expect(rootIndex.status).toBe(404); // no index.html in root -> 404, no listing
    const rootUnslashed = await request(server.app).get(`/${keyA}`);
    expect(rootUnslashed.status).toBe(301);
    expect(rootUnslashed.headers.location).toBe(`/${keyA}/`);
    const empty = await request(server.app).get(`/${keyA}/empty-dir/`);
    expect(empty.status).toBe(404);
  });

  it("supports Range requests (single range, 206)", async () => {
    const res = await request(server.app).get(`/${keyA}/hello.txt`).set("Range", "bytes=6-11");
    expect(res.status).toBe(206);
    expect(res.text).toBe("public");
    expect(res.headers["content-range"]).toBe(`bytes 6-11/${"hello public".length}`);
  });

  it("other methods are 405", async () => {
    const res = await request(server.app).post(`/${keyA}/hello.txt`).send("x");
    expect(res.status).toBe(405);
    expect(res.headers.allow).toBe("GET, HEAD");
  });
});

describe("human-friendly publicAlias", () => {
  it("serves the same content and headers as the key URL", async () => {
    const byKey = await request(server.app).get(`/${keyA}/hello.txt`);
    const byAlias = await request(server.app).get("/team-a/hello.txt");
    expect(byAlias.status).toBe(200);
    expect(byAlias.text).toBe(byKey.text);
    expect(byAlias.headers["content-type"]).toBe(byKey.headers["content-type"]);
    expect(byAlias.headers.etag).toBe(byKey.headers.etag);
    expect(byAlias.headers["content-security-policy"]).toBe("sandbox");
  });

  it("serves index.html and redirects non-slash forms with the alias preserved", async () => {
    const unslashed = await request(server.app).get("/team-a/sub");
    expect(unslashed.status).toBe(301);
    expect(unslashed.headers.location).toBe("/team-a/sub/");
    const slashed = await request(server.app).get("/team-a/sub/");
    expect(slashed.status).toBe(200);
    expect(slashed.text).toBe("<html>sub-index</html>");
    const rootUnslashed = await request(server.app).get("/team-a");
    expect(rootUnslashed.status).toBe(301);
    expect(rootUnslashed.headers.location).toBe("/team-a/");
  });

  it("root A's alias never serves root B content", async () => {
    fs.writeFileSync(path.join(base, "team-b", "alias-secret.txt"), "B-SECRET");
    const res = await request(server.app).get("/team-a/../team-b/alias-secret.txt");
    expect(res.status).toBe(404);
    const direct = await request(server.app).get("/team-b/alias-secret.txt");
    expect(direct.status).toBe(404); // root B has no alias
    const viaKey = await request(server.app).get(`/${keyB}/alias-secret.txt`);
    expect(viaKey.status).toBe(200);
  });
});

describe("uniform 404s", () => {
  const cases: [string, () => Promise<request.Response>][] = [
    ["unknown key", () => request(server.app).get("/ZZZZZZZZZZZZZZZZZZZZZZZZ/f")],
    ["unknown alias", () => request(server.app).get("/no-such-team/f")],
    ["wrong key of correct length", () => request(server.app).get("/BBBBBBBBBBBBBBBBBBBBAAAA/f")],
    ["valid key, missing file", () => request(server.app).get(`/${keyA}/missing.bin`)],
    ["valid key, missing dir", () => request(server.app).get(`/${keyA}/missing/f`)],
    ["valid key, traversal", () => request(server.app).get(`/${keyA}/..%2f..%2fetc%2fpasswd`)],
    ["valid key, double encoded", () => request(server.app).get(`/${keyA}/%252e%252e/x`)],
    ["valid key, backslash", () => request(server.app).get(`/${keyA}/..%5cx`)],
    ["valid key, NUL", () => request(server.app).get(`/${keyA}/x%00y`)],
    ["no key at all", () => request(server.app).get("/")],
    ["key but root dir of missing index", () => request(server.app).get(`/${keyA}/sub/x/`)],
  ];

  it.each(cases)("indistinguishable 404: %s", async (_label, make) => {
    const res = await make();
    expect(res.status).toBe(404);
  });

  it("the exact body bytes are identical for all 404 shapes", async () => {
    const bodies: string[] = [];
    const headerSets: string[] = [];
    for (const [, make] of cases) {
      const res = await make();
      bodies.push(res.text);
      headerSets.push(
        JSON.stringify({
          ct: res.headers["content-type"],
          vary: res.headers.vary ?? null,
        } as Record<string, string | null>),
      );
    }
    expect(new Set(bodies).size).toBe(1);
    expect(bodies[0]).toBe(JSON.stringify({ error: "not found" }));
    expect(new Set(headerSets).size).toBe(1);
  });

  it("a malformed percent-encoding is a 404, not a 500", async () => {
    const res = await request(server.app).get(`/${keyA}/%zz`);
    expect(res.status).toBe(404);
  });
});

describe("isolation", () => {
  it("root A's key never serves root B content", async () => {
    fs.writeFileSync(path.join(base, "team-b", "secret.txt"), "B-SECRET");
    const res = await request(server.app).get(`/${keyA}/../team-b/secret.txt`);
    expect(res.status).toBe(404);
    const direct = await request(server.app).get(`/${keyB}/secret.txt`);
    expect(direct.status).toBe(200);
  });

  it("a bearer token does not work as a public key and vice versa", async () => {
    const asKey = await request(server.app).get(`/${tokenA}/hello.txt`);
    expect(asKey.status).toBe(404);
    const asBearer = await rawRequest(server.port, {
      method: "GET",
      path: "/files/hello.txt",
      headers: { authorization: `Bearer ${keyA}` },
    });
    expect(asBearer.status).toBe(401);
  });
});
