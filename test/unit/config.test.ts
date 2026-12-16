import { afterEach, beforeEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { loadConfig, ConfigError, RESERVED_PUBLIC_KEYS } from "../../src/config.js";
import { hashToken } from "../../src/auth.js";
import { makeBaseDir } from "../helpers.js";

let hashCounter = 0;

let base: string;
let dirA: string;
let dirB: string;

beforeEach(() => {
  base = makeBaseDir("cfg");
  dirA = path.join(base, "a");
  dirB = path.join(base, "ab");
  fs.mkdirSync(dirA);
  fs.mkdirSync(dirB);
});
afterEach(() => {
  fs.rmSync(base, { recursive: true, force: true });
});

const tokenHash = (name: string): string => hashToken(`tok-${name}-${hashCounter++}`);

function rootJson(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    name: "root-a",
    tokenHash: tokenHash("root-a"),
    rootPath: dirA,
    permissions: ["read"],
    ...overrides,
  };
}

function configJson(
  roots: Record<string, unknown>[],
  server: Record<string, unknown> = {},
): string {
  return JSON.stringify({
    server: { host: "127.0.0.1", port: 3909, trustProxy: true, ...server },
    limits: {},
    publicServing: {},
    roots,
  });
}

async function loadJson(
  roots: Record<string, unknown>[],
  env: NodeJS.ProcessEnv = { CONFIG_JSON: "" },
  server: Record<string, unknown> = {},
): Promise<unknown> {
  return await loadConfig({ env: { ...env, CONFIG_JSON: configJson(roots, server) } });
}

describe("config loading", () => {
  it("applies defaults and HOST/PORT env overrides", async () => {
    const cfg = await loadJson([rootJson()], { CONFIG_JSON: "", HOST: "0.0.0.0", PORT: "5151" });
    const c = cfg as { server: { host: string; port: number } };
    expect(c.server.host).toBe("0.0.0.0");
    expect(c.server.port).toBe(5151);
  });

  it("rejects invalid PORT env", async () => {
    await expect(loadJson([rootJson()], { CONFIG_JSON: "", PORT: "x99" })).rejects.toBeInstanceOf(
      ConfigError,
    );
  });

  it("reads a config file from CONFIG_PATH", async () => {
    const file = path.join(base, "config.json");
    fs.writeFileSync(file, configJson([rootJson()]));
    const cfg = (await loadConfig({ env: { CONFIG_PATH: file } })) as {
      roots: { name: string }[];
    };
    expect(cfg.roots[0]?.name).toBe("root-a");
  });

  it("errors when both CONFIG_PATH and CONFIG_JSON are set", async () => {
    await expect(
      loadConfig({ env: { CONFIG_PATH: "/tmp/x.json", CONFIG_JSON: "{}" } }),
    ).rejects.toThrow(/mutually exclusive/i);
  });

  it("errors when the config file does not exist", async () => {
    await expect(
      loadConfig({ env: { CONFIG_PATH: path.join(base, "missing.json") } }),
    ).rejects.toThrow(/cannot read config file/);
  });

  it("errors on invalid JSON", async () => {
    await expect(loadConfig({ env: { CONFIG_JSON: "{ nope" } })).rejects.toThrow(/not valid JSON/);
  });

  it("rejects unknown config keys (strict schema)", async () => {
    await expect(
      loadConfig({ env: { CONFIG_JSON: JSON.stringify({ servers: {}, roots: [] }) } }),
    ).rejects.toBeInstanceOf(ConfigError);
  });
});

describe("startup validation rules", () => {
  const failures: [string, () => Record<string, unknown>[]][] = [
    [
      "duplicate tokenHash",
      () => {
        const dup = rootJson({ name: "a" });
        return [dup, { ...rootJson({ name: "b", rootPath: dirB }), tokenHash: dup.tokenHash }];
      },
    ],
    [
      "duplicate publicKey",
      () => [
        rootJson({ name: "a", publicKey: "AAAAAAAAAAAAAAAAAAAAAA" }),
        rootJson({ name: "b", rootPath: dirB, publicKey: "AAAAAAAAAAAAAAAAAAAAAA" }),
      ],
    ],
    [
      "duplicate rootPath (realpath equal)",
      () => [rootJson({ name: "a" }), rootJson({ name: "b", rootPath: `${dirA}/../a` })],
    ],
    [
      "nested roots",
      () => [rootJson({ name: "a" }), rootJson({ name: "b", rootPath: `${dirA}/nested` })],
    ],
    ["missing rootPath", () => [rootJson({ rootPath: path.join(base, "nope") })]],
    ["relative rootPath", () => [rootJson({ rootPath: "relative/path" })]],
    ["short publicKey", () => [rootJson({ publicKey: "abc123" })]],
    ["reserved publicKey", () => [rootJson({ publicKey: "health" })]],
    [
      "uppercase publicAlias",
      () => [rootJson({ publicKey: "AAAAAAAAAAAAAAAAAAAAAA", publicAlias: "Team-A" })],
    ],
    [
      "publicAlias with dot",
      () => [rootJson({ publicKey: "AAAAAAAAAAAAAAAAAAAAAA", publicAlias: "team.a" })],
    ],
    [
      "reserved publicAlias",
      () => [rootJson({ publicKey: "AAAAAAAAAAAAAAAAAAAAAA", publicAlias: "mcp" })],
    ],
    ["publicAlias without publicKey", () => [rootJson({ publicAlias: "team-a" })]],
    [
      "duplicate publicAlias",
      () => [
        rootJson({ name: "a", publicKey: "AAAAAAAAAAAAAAAAAAAAAA", publicAlias: "team" }),
        rootJson({
          name: "b",
          rootPath: dirB,
          publicKey: "BBBBBBBBBBBBBBBBBBBBBBBB",
          publicAlias: "team",
        }),
      ],
    ],
    [
      "publicAlias collides with another root's publicKey",
      () => [
        rootJson({ name: "a", publicKey: "aaaaaaaaaaaaaaaaaaaaaa" }),
        rootJson({
          name: "b",
          rootPath: dirB,
          publicKey: "BBBBBBBBBBBBBBBBBBBBBBBB",
          publicAlias: "aaaaaaaaaaaaaaaaaaaaaa",
        }),
      ],
    ],
    ["empty permissions", () => [rootJson({ permissions: [] })]],
    ["invalid permission", () => [rootJson({ permissions: ["read", "admin"] })]],
    ["bad tokenHash format", () => [rootJson({ tokenHash: "sha256:zzzz" })]],
    ["bad name", () => [rootJson({ name: "has space" })]],
  ];

  it.each(failures)("fails: %s", async (_label, buildRoots) => {
    await expect(loadJson(buildRoots())).rejects.toBeInstanceOf(ConfigError);
  });

  it("names reserved public key segments", () => {
    expect([...RESERVED_PUBLIC_KEYS]).toEqual(["mcp", "files", "health"]);
  });

  it("accepts a publicAlias alongside a publicKey and threads it through", async () => {
    const cfg = (await loadJson([
      rootJson({ publicKey: "AAAAAAAAAAAAAAAAAAAAAA", publicAlias: "team-a" }),
    ])) as { roots: { publicAlias?: string }[] };
    expect(cfg.roots[0]?.publicAlias).toBe("team-a");
  });

  it("createMissingRoots creates a missing root (mode 0750) instead of failing", async () => {
    const missing = path.join(base, "created");
    const cfg = await loadJson(
      [rootJson({ rootPath: missing })],
      {
        CONFIG_JSON: "",
      },
      { createMissingRoots: true },
    );
    const c = cfg as { server: { createMissingRoots: boolean }; roots: unknown[] };
    expect(c.server.createMissingRoots).toBe(true);
    expect(fs.existsSync(missing)).toBe(true);
    expect(c.roots).toHaveLength(1);
    expect(fs.statSync(missing).mode & 0o777 & 0o022).toBe(0); // group/other write masked
    fs.rmSync(missing, { recursive: true, force: true });
  });

  it("resolveRootPath reports non-directory rootPath", async () => {
    const file = path.join(base, "file.txt");
    fs.writeFileSync(file, "x");
    await expect(loadJson([rootJson({ rootPath: file })])).rejects.toThrow(/not a directory/);
  });

  it("accepts sibling roots with prefix-overlapping names (team-a vs team-ab)", async () => {
    const cfg = (await loadJson([
      rootJson({ name: "team-a" }),
      rootJson({ name: "team-ab", rootPath: dirB }),
    ])) as { roots: unknown[] };
    expect(cfg.roots).toHaveLength(2);
  });

  it("rootPath / is rejected as probably unintended", async () => {
    await expect(loadJson([rootJson({ rootPath: "/" })])).rejects.toThrow(/whole filesystem/);
  });
});
