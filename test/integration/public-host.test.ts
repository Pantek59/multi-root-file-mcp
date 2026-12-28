/**
 * Public per-root subdomain hosting integration tests (publicServing.hostSuffix):
 * the Host header selects the root, responses carry no CSP sandbox (real
 * per-app origin for SPAs) and unknown subdomains are uniform 404s that do not
 * trip the auth rate limiter. The key/alias path surface on the main origin
 * stays sandboxed.
 */
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { buildConfig, makeBaseDir, startServer, type TestServer } from "../helpers.js";

const HOST_A = "team-a.apps.test";
let base: string;
let server: TestServer;
let keyA: string;

beforeAll(async () => {
  base = makeBaseDir("public-host-it");
  const dirA = fs.mkdtempSync(path.join(base, "team-a"));
  fs.writeFileSync(path.join(dirA, "hello.txt"), "hello subdomain");
  fs.writeFileSync(path.join(dirA, "index.html"), "<html><body>spa</body></html>");
  const sub = path.join(dirA, "sub");
  fs.mkdirSync(sub, { recursive: true });
  fs.writeFileSync(path.join(sub, "index.html"), "<html>sub-index</html>");

  const built = buildConfig(
    [
      {
        name: "team-a",
        dir: dirA,
        publicKey: "AAAAAAAAAAAAAAAAAAAAAAAA",
        publicAlias: "team-a",
      },
    ],
    { hostSuffix: "apps.test" },
  );
  keyA = built.publicKeys.get("team-a") as string;
  server = await startServer(built.config);
});

afterAll(async () => {
  await server?.close();
  await fs.promises.rm(base, { recursive: true, force: true });
});

describe("host-routed serving", () => {
  it("serves a file for <alias>.<hostSuffix> without CSP sandbox", async () => {
    const res = await request(server.app).get("/hello.txt").set("Host", HOST_A);
    expect(res.status).toBe(200);
    expect(res.text).toBe("hello subdomain");
    expect(res.headers["content-type"]).toBe("text/plain; charset=utf-8");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.headers["content-security-policy"]).toBeUndefined();
    expect(res.headers.etag).toMatch(/^"\d+-[\d.]+"/);
  });

  it("matches the Host header case-insensitively", async () => {
    const res = await request(server.app).get("/hello.txt").set("Host", "TEAM-A.Apps.Test");
    expect(res.status).toBe(200);
    expect(res.text).toBe("hello subdomain");
  });

  it("serves index.html for the root and directories, redirects non-slash forms", async () => {
    const root = await request(server.app).get("/").set("Host", HOST_A);
    expect(root.status).toBe(200);
    expect(root.text).toBe("<html><body>spa</body></html>");
    const unslashed = await request(server.app).get("/sub").set("Host", HOST_A);
    expect(unslashed.status).toBe(301);
    expect(unslashed.headers.location).toBe("/sub/");
    const slashed = await request(server.app).get("/sub/").set("Host", HOST_A);
    expect(slashed.status).toBe(200);
    expect(slashed.text).toBe("<html>sub-index</html>");
  });

  it("supports HEAD like the path surface", async () => {
    const res = await request(server.app).head("/hello.txt").set("Host", HOST_A);
    expect(res.status).toBe(200);
    expect(res.headers["content-length"]).toBe(String("hello subdomain".length));
  });

  it("unknown subdomains under the suffix are uniform 404s", async () => {
    const res = await request(server.app).get("/hello.txt").set("Host", "nope.apps.test");
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: "not found" });
  });

  it("the exact suffix host is routed as a miss, not key dispatch", async () => {
    const res = await request(server.app).get("/").set("Host", "apps.test");
    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: "not found" });
  });

  it("host misses do not count as auth failures (rate limiter stays clean)", async () => {
    for (let i = 0; i < 25; i++) {
      await request(server.app).get("/x").set("Host", `scan-${i}.apps.test`);
    }
    const ok = await request(server.app).get("/hello.txt").set("Host", HOST_A);
    expect(ok.status).toBe(200);
  });

  it("paths outside the root are still not served", async () => {
    const res = await request(server.app).get("/../etc/passwd").set("Host", HOST_A);
    expect(res.status).toBe(404);
  });

  it("the key and alias path surface on the main origin stays sandboxed", async () => {
    const byKey = await request(server.app).get(`/${keyA}/hello.txt`).set("Host", "main.test");
    expect(byKey.status).toBe(200);
    expect(byKey.headers["content-security-policy"]).toBe("sandbox");
    const byAlias = await request(server.app).get("/team-a/hello.txt").set("Host", "main.test");
    expect(byAlias.status).toBe(200);
    expect(byAlias.headers["content-security-policy"]).toBe("sandbox");
  });
});

describe("main-origin exemption (hostSuffix containing the main host)", () => {
  let exemptServer: TestServer;
  let exemptBase: string;
  let exemptKey: string;

  beforeAll(async () => {
    exemptBase = makeBaseDir("public-host-exempt");
    const dirA = fs.mkdtempSync(path.join(exemptBase, "team-a"));
    fs.writeFileSync(path.join(dirA, "hello.txt"), "hello exempt");
    // publicBaseUrl sits INSIDE the suffix domain: the main origin must be
    // exempted from subdomain routing so key/alias path serving keeps working.
    const built = buildConfig(
      [
        {
          name: "team-a",
          dir: dirA,
          publicKey: "AAAAAAAAAAAAAAAAAAAAAAAA",
          publicAlias: "team-a",
        },
      ],
      { hostSuffix: "test", publicBaseUrl: "http://main.test" },
    );
    exemptKey = built.publicKeys.get("team-a") as string;
    exemptServer = await startServer(built.config);
  });

  afterAll(async () => {
    await exemptServer?.close();
    await fs.promises.rm(exemptBase, { recursive: true, force: true });
  });

  it("serves key paths on the main host with the CSP sandbox", async () => {
    const res = await request(exemptServer.app)
      .get(`/${exemptKey}/hello.txt`)
      .set("Host", "main.test");
    expect(res.status).toBe(200);
    expect(res.text).toBe("hello exempt");
    expect(res.headers["content-security-policy"]).toBe("sandbox");
  });

  it("serves alias paths on the main host with the CSP sandbox", async () => {
    const res = await request(exemptServer.app).get("/team-a/hello.txt").set("Host", "main.test");
    expect(res.status).toBe(200);
    expect(res.headers["content-security-policy"]).toBe("sandbox");
  });

  it("still routes alias subdomains without sandbox and 404-misses others", async () => {
    const app = await request(exemptServer.app).get("/hello.txt").set("Host", "team-a.test");
    expect(app.status).toBe(200);
    expect(app.text).toBe("hello exempt");
    expect(app.headers["content-security-policy"]).toBeUndefined();
    const miss = await request(exemptServer.app).get("/").set("Host", "other.test");
    expect(miss.status).toBe(404);
    expect(miss.body).toEqual({ error: "not found" });
  });
});
