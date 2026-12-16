import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runCli, generateToken, generateKey } from "../../src/cli.js";

let base: string | undefined;
afterEach(() => {
  if (base !== undefined) fs.rmSync(base, { recursive: true, force: true });
  delete process.env.CONFIG_JSON;
  delete process.env.CONFIG_PATH;
});

function captureStdout(fn: () => void | Promise<void>): Promise<string[]> {
  const lines: string[] = [];
  const orig = console.log;
  const errOrig = console.error;
  console.log = (...args: unknown[]): void => {
    lines.push(args.map(String).join(" "));
  };
  console.error = (...args: unknown[]): void => {
    lines.push(args.map(String).join(" "));
  };
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      console.log = orig;
      console.error = errOrig;
    })
    .then(() => lines);
}

describe("cli tokens/keys", () => {
  it("generate-token prints mcp_ token + sha256 hash (not stored)", async () => {
    const lines = await captureStdout(() => runCli(["generate-token"]));
    const out = lines.join("\n");
    expect(out).toMatch(/token: mcp_[A-Za-z0-9_-]{43}/); // 32 bytes base64url = 43 chars
    expect(out).toMatch(/tokenHash: sha256:[0-9a-f]{64}/);
  });

  it("generateToken() shape is machine-checkable", () => {
    const { token, tokenHash } = generateToken();
    expect(token.startsWith("mcp_")).toBe(true);
    expect(token.startsWith("Bearer ")).toBe(false);
    expect(tokenHash.startsWith("sha256:")).toBe(true);
  });

  it("generate-key yields base64url with >=22 chars", () => {
    expect(generateKey()).toMatch(/^[A-Za-z0-9_-]{22,}$/);
  });
});

describe("cli add-root", () => {
  it("prints token once, optional key, and a JSON config entry", async () => {
    const lines = await captureStdout(() =>
      runCli([
        "add-root",
        "--name",
        "team-a",
        "--path",
        "/data/team-a",
        "--permissions",
        "read,create",
        "--public",
      ]),
    );
    const out = lines.join("\n");
    expect(out).toMatch(/store it now, shown once/);
    expect(out).toMatch(/mcp_[A-Za-z0-9_-]{43}/);
    expect(out).toMatch(/publicKey: [A-Za-z0-9_-]{22,}/);
    const entry = JSON.parse(out.slice(out.indexOf("{"))) as Record<string, unknown>;
    expect(entry).toEqual({
      name: "team-a",
      tokenHash: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
      rootPath: "/data/team-a",
      permissions: ["read", "create"],
      publicKey: expect.stringMatching(/^[A-Za-z0-9_-]{22,}$/),
    });
    // the printed tokenHash must hash the printed token
    const tokenLine = lines.find((l) => l.includes("mcp_")) ?? "";
    const token = tokenLine.slice(tokenLine.indexOf("mcp_"));
    const printedHash = (entry.tokenHash as string).slice("sha256:".length);
    const crypto = await import("node:crypto");
    expect(crypto.createHash("sha256").update(token, "utf8").digest("hex")).toBe(printedHash);
  });

  it("prints the alias with --public --alias and puts it in the entry", async () => {
    const lines = await captureStdout(() =>
      runCli([
        "add-root",
        "--name",
        "team-a",
        "--path",
        "/data/team-a",
        "--public",
        "--alias",
        "team-a",
      ]),
    );
    const out = lines.join("\n");
    expect(out).toMatch(/publicAlias: team-a/);
    const entry = JSON.parse(out.slice(out.indexOf("{"))) as Record<string, unknown>;
    expect(entry.publicAlias).toBe("team-a");
    expect(entry.publicKey).toEqual(expect.stringMatching(/^[A-Za-z0-9_-]{22,}$/));
  });

  it("rejects bad inputs", async () => {
    expect(await runCli(["add-root", "--name", "x"])).toBe(1);
    expect(await runCli(["add-root", "--name", "x", "--path", "relative"])).toBe(1);
    expect(
      await runCli(["add-root", "--name", "x", "--path", "/p", "--permissions", "admin"]),
    ).toBe(1);
    expect(await runCli(["add-root", "--name", "x", "--path", "/p", "--alias", "team-a"])).toBe(1);
    expect(
      await runCli(["add-root", "--name", "x", "--path", "/p", "--public", "--alias", "Bad_Alias"]),
    ).toBe(1);
    expect(await runCli(["nonsense"])).toBe(2);
    expect(await runCli([])).toBe(2);
  });
});

describe("cli validate-config", () => {
  function configText(roots: object[]): string {
    return JSON.stringify({
      server: { host: "127.0.0.1", port: 4001, trustProxy: true },
      limits: {},
      publicServing: {},
      roots,
    });
  }

  it("validates a good config file via --config", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cfg-cli-"));
    const root = fs.mkdtempSync(path.join(dir, "root"));
    const file = path.join(dir, "config.json");
    fs.writeFileSync(
      file,
      configText([
        {
          name: "a",
          tokenHash: generateToken().tokenHash,
          rootPath: root,
          permissions: ["read"],
        },
      ]),
    );
    const lines = await captureStdout(() =>
      runCli(["validate-config", "--config", file]).then(() => undefined),
    );
    const out = lines.join("\n");
    expect(out).toContain("config valid: 1 root(s)");
    expect(out).toMatch(/a: .+ \[read\]/);
    // no raw token material in the output (hashes only)
    expect(out).not.toMatch(/mcp_[A-Za-z0-9_-]{43}/);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("exits 1 with all issues for a broken config (semantic checks)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cfg-cli-"));
    const root = fs.mkdtempSync(path.join(dir, "root"));
    const file = path.join(dir, "bad.json");
    const hash = generateToken().tokenHash;
    fs.writeFileSync(
      file,
      configText([
        { name: "a", tokenHash: hash, rootPath: root, permissions: ["read"] },
        { name: "b", tokenHash: hash, rootPath: root, permissions: ["read"] },
        {
          name: "c",
          tokenHash: generateToken().tokenHash,
          rootPath: path.join(dir, "missing"),
          permissions: ["read"],
        },
        {
          name: "d",
          tokenHash: generateToken().tokenHash,
          rootPath: root,
          permissions: ["read"],
          publicKey: "AAAAAAAAAAAAAAAAAAAAAA",
        },
        {
          name: "e",
          tokenHash: generateToken().tokenHash,
          rootPath: root,
          permissions: ["read"],
          publicKey: "AAAAAAAAAAAAAAAAAAAAAA",
        },
      ]),
    );
    const lines = await captureStdout(() =>
      runCli(["validate-config", "--config", file]).then(() => undefined),
    );
    const out = lines.join("\n");
    expect(out).toContain("duplicate tokenHash");
    expect(out).toContain("duplicate publicKey");
    expect(out).toContain("does not exist");
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("reports zod-level failures (empty permission set)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cfg-cli3-"));
    const root = fs.mkdtempSync(path.join(dir, "root"));
    const file = path.join(dir, "bad2.json");
    fs.writeFileSync(
      file,
      configText([
        { name: "a", tokenHash: generateToken().tokenHash, rootPath: root, permissions: [] },
      ]),
    );
    const lines = await captureStdout(() =>
      runCli(["validate-config", "--config", file]).then(() => undefined),
    );
    expect(lines.join("\n")).toContain("at least one permission");
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("uses CONFIG_JSON when set", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cfg-cli2-"));
    const root = fs.mkdtempSync(path.join(dir, "root"));
    process.env.CONFIG_JSON = configText([
      {
        name: "envroot",
        tokenHash: generateToken().tokenHash,
        rootPath: root,
        permissions: ["read"],
      },
    ]);
    const lines = await captureStdout(() => runCli(["validate-config"]).then(() => undefined));
    expect(lines.join("\n")).toContain("envroot");
  });
});
