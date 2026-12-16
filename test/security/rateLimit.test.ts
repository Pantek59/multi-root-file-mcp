/**
 * Security: rate limiting on failed Bearer auth and failed public-key lookups,
 * with Retry-After and success-driven resets. Each test uses a unique
 * X-Forwarded-For pair (trustProxy=1) so the buckets are independent.
 */
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import {
  buildConfig,
  buildRoot,
  makeBaseDir,
  startServer,
  subdir,
  type TestServer,
} from "../helpers.js";

let base: string;
let server: TestServer;
let token: string;
let key: string;

beforeAll(async () => {
  base = makeBaseDir("rl");
  const dir = subdir(base, "team-a");
  fs.writeFileSync(path.join(dir, "f.txt"), "content");
  const root = buildRoot({ name: "team-a", dir, publicKey: "RLKey_0123456789-_abcdef" });
  key = "RLKey_0123456789-_abcdef";
  token = root.token;
  const built = buildConfig([{ name: "team-a", dir, publicKey: key }], {
    rateLimit: { enabled: true, windowMs: 60_000, maxFailures: 5 },
  });
  built.config.roots[0] = root.context;
  server = await startServer(built.config);
});

afterAll(async () => {
  await server?.close();
  await fs.promises.rm(base, { recursive: true, force: true });
});

const as = (ip: string): string => `X-Forwarded-For: ${ip}.1, ${ip}.2`;

describe("bearer auth failures", () => {
  it("429 with Retry-After after maxFailures; 401 before that", async () => {
    const xff = as("10.1");
    for (let i = 0; i < 5; i++) {
      const res = await request(server.app)
        .get("/files/f.txt")
        .set("authorization", "Bearer mcp_wrong")
        .set("X-Forwarded-For", `${"10.1.0.1"}, ${"10.1.0.2"}`);
      void xff;
      expect(res.status).toBe(401);
      expect(res.headers["www-authenticate"]).toBe("Bearer");
    }
    const blocked = await request(server.app)
      .get("/files/f.txt")
      .set("authorization", "Bearer mcp_wrong")
      .set("X-Forwarded-For", "10.1.0.1, 10.1.0.2");
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
    expect(blocked.body).toEqual({ error: "too many requests" });
    // health is unauthenticated and unthrottled
    expect((await request(server.app).get("/health")).status).toBe(200);
    // even a VALID token from that IP is blocked (limit is per IP...)
    const filesBlocked = await request(server.app)
      .get("/files/f.txt")
      .set("authorization", `Bearer ${token}`)
      .set("X-Forwarded-For", "10.1.0.1, 10.1.0.2");
    expect(filesBlocked.status).toBe(429);
    // ...but a different IP is unaffected
    const other = await request(server.app)
      .get("/files/f.txt")
      .set("authorization", "Bearer mcp_wrong")
      .set("X-Forwarded-For", "10.9.0.1, 10.9.0.2");
    expect(other.status).toBe(401);
  });

  it("a successful request clears the failure counter", async () => {
    for (let i = 0; i < 3; i++) {
      await request(server.app)
        .get("/files/f.txt")
        .set("authorization", "Bearer mcp_wrong")
        .set("X-Forwarded-For", "10.2.0.1, 10.2.0.2");
    }
    const ok = await request(server.app)
      .get("/files/f.txt")
      .set("authorization", `Bearer ${token}`)
      .set("X-Forwarded-For", "10.2.0.1, 10.2.0.2");
    expect(ok.status).toBe(200);
    for (let i = 0; i < 4; i++) {
      const res = await request(server.app)
        .get("/files/f.txt")
        .set("authorization", "Bearer mcp_wrong")
        .set("X-Forwarded-For", "10.2.0.1, 10.2.0.2");
      expect(res.status).toBe(401);
    }
  });
});

describe("public key lookup failures", () => {
  it("429 after repeated unknown keys; successes do not count", async () => {
    for (let i = 0; i < 5; i++) {
      const res = await request(server.app)
        .get(`/unknown-key-${i}-AAAAAAAAAAAAAAAAAA/f.txt`)
        .set("X-Forwarded-For", "10.3.0.1, 10.3.0.2");
      expect(res.status).toBe(404);
    }
    const blocked = await request(server.app)
      .get("/unknown-key-99-AAAAAAAAAAAAAAAAAA/f.txt")
      .set("X-Forwarded-For", "10.3.0.1, 10.3.0.2");
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);

    // a different IP with the valid key works fine
    const okPublic = await request(server.app)
      .get(`/${key}/f.txt`)
      .set("X-Forwarded-For", "10.4.0.1, 10.4.0.2");
    expect(okPublic.status).toBe(200);
    const still = await request(server.app)
      .get("/unknown-key2-AAAAAAAAAAAAAAAAAA/f.txt")
      .set("X-Forwarded-For", "10.4.0.1, 10.4.0.2");
    expect(still.status).toBe(404);
  });

  it("unknown alias lookups count as failures too", async () => {
    for (let i = 0; i < 5; i++) {
      const res = await request(server.app)
        .get(`/no-such-team-${i}/f.txt`)
        .set("X-Forwarded-For", "10.5.0.1, 10.5.0.2");
      expect(res.status).toBe(404);
    }
    const blocked = await request(server.app)
      .get("/no-such-team-99/f.txt")
      .set("X-Forwarded-For", "10.5.0.1, 10.5.0.2");
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
  });
});
