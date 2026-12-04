/**
 * Security: denied globs. Denied paths are invisible in listings, not found
 * for reads, refused for writes (create, update, delete, move/copy both ways,
 * HTTP PUT), and not served publicly. Recursive deletes fail entirely.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { setupSecurity, type SecurityHarness } from "./harness.js";

let h: SecurityHarness;

beforeAll(async () => {
  h = await setupSecurity([".git/**", ".env", "private/**", "secrets", "sub/.hidden"]);
  const alpha = h.rootAlpha;
  fs.mkdirSync(path.join(alpha, ".git"), { recursive: true });
  fs.writeFileSync(path.join(alpha, ".git", "config"), "GITLEAKS");
  fs.writeFileSync(path.join(alpha, ".env"), "SECRET-ENV");
  fs.mkdirSync(path.join(alpha, "private"), { recursive: true });
  fs.writeFileSync(path.join(alpha, "private", "vault.txt"), "VAULT");
  fs.writeFileSync(path.join(alpha, "secrets"), "SECRETS-FILE");
  fs.mkdirSync(path.join(alpha, "sub"), { recursive: true });
  fs.writeFileSync(path.join(alpha, "sub", ".hidden"), "HIDDEN");
  fs.writeFileSync(path.join(alpha, "open.txt"), "OPEN");
});

afterAll(async () => {
  await h?.cleanup();
});

const t = (): string => h.tokens.alpha;

describe("invisible in listings", () => {
  it("flat and recursive listings omit denied entries", async () => {
    const ls = JSON.stringify(await h.toolOk(t(), "list_directory", { path: "" }));
    expect(ls).not.toContain(".git");
    expect(ls).not.toContain(".env");
    expect(ls).not.toContain("private");
    expect(ls).not.toContain('"secrets"');
    expect(ls).toContain("open.txt");
    const rec = JSON.stringify(
      await h.toolOk(t(), "list_directory", { path: "", recursive: true }),
    );
    expect(rec).not.toContain(".git");
    expect(rec).not.toContain("vault.txt");
    expect(rec).not.toContain(".hidden");
  });

  it("denied paths are not found for stat/read (behaviour as non-existent)", async () => {
    for (const target of [".git/config", ".env", "private/vault.txt", "secrets", "sub/.hidden"]) {
      const stat = await h.toolErr(t(), "stat", { path: target });
      expect(stat).toContain("not found");
      const read = await h.toolErr(t(), "read_file", { path: target });
      expect(read).toContain("not found");
      expect(read).not.toContain("VAULT");
    }
  });

  it("a link through a denied location is treated as denied", async () => {
    fs.symlinkSync(
      path.join(h.rootAlpha, "private", "vault.txt"),
      path.join(h.rootAlpha, "vault-link"),
    );
    try {
      const read = await h.toolErr(t(), "read_file", { path: "vault-link" });
      expect(read).toContain("not found");
      const ls = JSON.stringify(await h.toolOk(t(), "list_directory", { path: "" }));
      expect(ls).not.toContain("vault-link");
    } finally {
      fs.unlinkSync(path.join(h.rootAlpha, "vault-link"));
    }
  });
});

describe("refused for writes (MCP)", () => {
  it("create at a denied path fails without touching the disk", async () => {
    const err = await h.toolErr(t(), "create_file", {
      path: "private/new.txt",
      content: "n",
    });
    expect(err).toContain("denied by server policy");
    expect(fs.existsSync(path.join(h.rootAlpha, "private", "new.txt"))).toBe(false);
    const err2 = await h.toolErr(t(), "create_file", { path: ".env", content: "x" });
    expect(err2).toContain("denied by server policy");
    expect(fs.existsSync(path.join(h.rootAlpha, ".env"))).toBe(true); // original intact
  });

  it("update and delete of denied paths fail", async () => {
    const before = fs.readFileSync(path.join(h.rootAlpha, ".git", "config"));
    await h.toolErr(t(), "update_file", { path: ".git/config", content: "REPLACED" });
    expect(fs.readFileSync(path.join(h.rootAlpha, ".git", "config")).equals(before)).toBe(true);
    const beforeEnv = fs.readFileSync(path.join(h.rootAlpha, ".env"));
    await h.toolErr(t(), "delete", { path: ".env" });
    expect(fs.readFileSync(path.join(h.rootAlpha, ".env")).equals(beforeEnv)).toBe(true);
  });

  it("create_directory into/from denied territory fails", async () => {
    await h.toolErr(t(), "create_directory", { path: "private/inner" });
    await h.toolErr(t(), "create_directory", { path: ".git/hooks/pre-x", parents: true });
    expect(fs.existsSync(path.join(h.rootAlpha, ".git", "hooks"))).toBe(false);
    expect(fs.existsSync(path.join(h.rootAlpha, "private", "inner"))).toBe(false);
  });
});

describe("move/copy with denied source or destination", () => {
  it("copy source is refused; copy destination is refused", async () => {
    const err = await h.toolErr(t(), "copy", { from: ".git/config", to: "leak.txt" });
    expect(err).toContain("denied");
    expect(fs.existsSync(path.join(h.rootAlpha, "leak.txt"))).toBe(false);
    const err2 = await h.toolErr(t(), "copy", { from: "open.txt", to: "private/leak.txt" });
    expect(err2).toContain("denied");
    await h.toolErr(t(), "copy", { from: "open.txt", to: "secrets" });
    expect(fs.existsSync(path.join(h.rootAlpha, "leak.txt"))).toBe(false);
  });

  it("move is refused in both directions, files and directories", async () => {
    await h.toolErr(t(), "move", { from: "open.txt", to: "private/moved.txt" });
    const err = await h.toolErr(t(), "move", { from: ".git/config", to: "moved-git" });
    expect(err).toContain("denied");
    await h.toolErr(t(), "move", { from: "private", to: "private-moved" });
    expect(fs.existsSync(path.join(h.rootAlpha, "private", "vault.txt"))).toBe(true);
    expect(fs.existsSync(path.join(h.rootAlpha, "private-moved"))).toBe(false);
  });
});

describe("recursive delete fails entirely on denied content", () => {
  it("nothing is removed when the subtree contains a denied path", async () => {
    fs.mkdirSync(path.join(h.rootAlpha, "withdenied", "secrets"), { recursive: true });
    fs.writeFileSync(path.join(h.rootAlpha, "withdenied", "a.txt"), "a");
    fs.writeFileSync(path.join(h.rootAlpha, "withdenied", "secrets", "v.txt"), "DENIED-INSIDE");
    const listingBefore = fs.readdirSync(path.join(h.rootAlpha, "withdenied"));
    const err = await h.toolErr(t(), "delete", { path: "withdenied", recursive: true });
    expect(err).toContain("denied");
    expect(fs.readdirSync(path.join(h.rootAlpha, "withdenied")).sort()).toEqual(
      [...listingBefore].sort(),
    );
    expect(fs.existsSync(path.join(h.rootAlpha, "withdenied", "a.txt"))).toBe(true);
    expect(fs.existsSync(path.join(h.rootAlpha, "withdenied", "secrets", "v.txt"))).toBe(true);
    // deleting a fully denied tree is refused as well
    await h.toolErr(t(), "delete", { path: "private", recursive: true });
    expect(fs.existsSync(path.join(h.rootAlpha, "private", "vault.txt"))).toBe(true);
    fs.rmSync(path.join(h.rootAlpha, "withdenied"), { recursive: true, force: true });
  });
});

describe("HTTP PUT respects denied globs", () => {
  it("PUT to denied paths -> 403; GET -> uniform 404", async () => {
    const put = await h.put(t(), "private/http.txt", "x");
    expect(put.status).toBe(403);
    expect(put.bodyText).toContain("denied");
    expect(fs.existsSync(path.join(h.rootAlpha, "private", "http.txt"))).toBe(false);
    const putEnv = await h.put(t(), ".env", "x");
    expect(putEnv.status).toBe(403);
    const get = await h.get(t(), ".git/config");
    expect(get.status).toBe(404);
    expect(get.body.toString()).toBe(JSON.stringify({ error: "not found" }));
  });
});

describe("public serving respects denied globs", () => {
  it("denied files are uniform 404 through the public key", async () => {
    const a = await h.pub(`/${h.keyAlpha}/.git/config`);
    const b = await h.pub(`/${h.keyAlpha}/missing.bin`);
    expect(a.status).toBe(404);
    expect(b.status).toBe(404);
    expect(a.body.toString()).toBe(b.body.toString());
    expect(JSON.stringify(a)).not.toContain("GITLEAKS");
  });
});
