import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Enforces "no other module may import fs for user-supplied paths" with a
 * grep test mirroring the ESLint no-restricted-imports rule (brief section 16).
 */
const srcDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "src");
const ALLOWED = new Set(["safeFs.ts", "config.ts"]);

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walk(p));
    } else if (entry.name.endsWith(".ts")) {
      out.push(p);
    }
  }
  return out;
}

const FS_IMPORT = /from\s+["'](node:)?fs(\/promises)?["']|require\(\s*["'](node:)?fs/;

describe("filesystem boundary", () => {
  it('src/ modules other than safeFs.ts/config.ts never import "fs"', () => {
    const files = walk(srcDir).map((p) => path.relative(srcDir, p));
    expect(files.length).toBeGreaterThan(15);
    const violations = files.filter((rel) => {
      if (ALLOWED.has(rel)) return false;
      return FS_IMPORT.test(fs.readFileSync(path.join(srcDir, rel), "utf8"));
    });
    expect(violations).toEqual([]);
  });

  it("only the whitelisted files import fs at all", () => {
    const importing = walk(srcDir)
      .map((p) => path.relative(srcDir, p))
      .filter((rel) => FS_IMPORT.test(fs.readFileSync(path.join(srcDir, rel), "utf8")));
    expect([...importing].sort()).toEqual(["config.ts", "safeFs.ts"]);
  });

  it("safeFs.ts exists and exports SafeFs", async () => {
    const mod = await import("../../src/safeFs.js");
    expect(typeof mod.SafeFs).toBe("function");
  });
});
