/**
 * Security: symlinks. Outside-resolving links are invisible/refused
 * everywhere; inside-resolving links are allowed; recursive delete and copy
 * never follow links; a swap during reads refuses rather than escaping.
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { setupSecurity, type SecurityHarness } from "./harness.js";

let h: SecurityHarness;

beforeAll(async () => {
  h = await setupSecurity();
  // Outside fixtures
  fs.writeFileSync(path.join(h.outside, "secret.txt"), "OUTSIDE-SECRET");
  fs.mkdirSync(path.join(h.outside, "secret-dir"), { recursive: true });
  fs.writeFileSync(path.join(h.outside, "secret-dir", "deep.txt"), "OUTSIDE-DEEP");
  // Inside fixtures
  fs.writeFileSync(path.join(h.rootAlpha, "plain.txt"), "plain");
  fs.mkdirSync(path.join(h.rootAlpha, "realdir"), { recursive: true });
  fs.writeFileSync(path.join(h.rootAlpha, "realdir", "in.txt"), "in-file");

  // Links inside alpha -> outside targets
  fs.symlinkSync(path.join(h.outside, "secret.txt"), path.join(h.rootAlpha, "link-out-file"));
  fs.symlinkSync(path.join(h.outside, "secret-dir"), path.join(h.rootAlpha, "link-out-dir"));
  // Dangling link
  fs.symlinkSync(path.join(h.outside, "no-exists"), path.join(h.rootAlpha, "link-dangling"));
  // Absolute escape link
  fs.symlinkSync("/etc/passwd", path.join(h.rootAlpha, "link-etc"));
  // Link pointing INSIDE the root (allowed)
  fs.symlinkSync(path.join(h.rootAlpha, "realdir"), path.join(h.rootAlpha, "link-in-dir"));
  fs.symlinkSync("plain.txt", path.join(h.rootAlpha, "link-in-file"));
});

afterAll(async () => {
  await h?.cleanup();
});

const OUTSIDE = "OUTSIDE-SECRET";

describe("outside-resolving symlinks are invisible", () => {
  it("listings omit them (root and recursive)", async () => {
    const ls = await h.toolOk(h.tokens.alpha, "list_directory", { path: "" });
    const names = JSON.stringify(ls);
    expect(names).not.toContain("link-out-file");
    expect(names).not.toContain("link-out-dir");
    expect(names).not.toContain("link-dangling");
    expect(names).not.toContain("link-etc");
    expect(names).toContain("link-in-dir"); // inside link is visible
    expect(names).toContain("link-in-file");
    const rec = await h.toolOk(h.tokens.alpha, "list_directory", {
      path: "",
      recursive: true,
    });
    expect(JSON.stringify(rec)).not.toContain("secret.txt");
    expect(JSON.stringify(rec)).not.toContain("OUTSIDE");
  });

  it("not found for stat/read via each link name", async () => {
    for (const name of ["link-out-file", "link-out-dir", "link-dangling", "link-etc"]) {
      const stat = await h.toolErr(h.tokens.alpha, "stat", { path: name });
      expect(stat).toContain("not found");
      const read = await h.toolErr(h.tokens.alpha, "read_file", { path: name });
      expect(read).toContain("not found");
      expect(read).not.toContain(OUTSIDE);
    }
    // a path THROUGH an outside dir link
    const deep = await h.toolErr(h.tokens.alpha, "read_file", {
      path: "link-out-dir/deep.txt",
    });
    expect(deep).toContain("not found");
  });

  it("not writable: create/update/delete through the link refuses", async () => {
    const t = h.tokens.alpha;
    expect(
      await h.toolErr(t, "create_file", { path: "link-out-dir/new.txt", content: "x" }),
    ).toContain("not found");
    expect(await h.toolErr(t, "update_file", { path: "link-out-file", content: "x" })).toContain(
      "not found",
    );
    // non-recursive delete refuses too (outside resolution)
    await h.toolErr(t, "delete", { path: "link-out-file" });
    expect(fs.readFileSync(path.join(h.outside, "secret.txt"), "utf8")).toBe(OUTSIDE);
    // dangling link: nothing to read, create refuses (path exists as link)
    expect(await h.toolErr(t, "read_file", { path: "link-dangling" })).toContain("not found");
  });

  it("not usable as copy or move source or destination", async () => {
    const t = h.tokens.alpha;
    await expect(
      (async () => {
        const err = await h.toolErr(t, "copy", { from: "link-out-file", to: "copied.txt" });
        expect(err).toContain("not found");
        const err2 = await h.toolErr(t, "copy", { from: "plain.txt", to: "link-out-dir/copy.txt" });
        expect(err2).toContain("not found");
        const err3 = await h.toolErr(t, "move", {
          from: "plain.txt",
          to: "link-out-dir/moved.txt",
        });
        expect(err3).toContain("not found");
        const err4 = await h.toolErr(t, "move", { from: "link-out-file", to: "moved-away" });
        expect(err4).toContain("not found");
        expect(fs.readFileSync(path.join(h.outside, "secret.txt"), "utf8")).toBe(OUTSIDE);
        expect(fs.existsSync(path.join(h.outside, "secret-dir", "copy.txt"))).toBe(false);
        expect(fs.existsSync(path.join(h.outside, "secret-dir", "moved.txt"))).toBe(false);
      })(),
    ).resolves.toBeUndefined();
  });

  it("not served publicly", async () => {
    const res = await h.pub(`/${h.keyAlpha}/link-out-file`);
    expect(res.status).toBe(404);
    const resDir = await h.pub(`/${h.keyAlpha}/link-out-dir/deep.txt`);
    expect(resDir.status).toBe(404);
    const dangling = await h.pub(`/${h.keyAlpha}/link-dangling`);
    expect(dangling.status).toBe(404);
  });

  it("not reachable via the /files endpoint", async () => {
    const res = await h.get(h.tokens.alpha, "link-out-file");
    expect(res.status).toBe(404);
    const deep = await h.get(h.tokens.alpha, "link-out-dir/deep.txt");
    expect(deep.status).toBe(404);
  });
});

describe("inside-resolving symlinks are allowed and resolve like targets", () => {
  it("stat/read through an inside link works", async () => {
    const stat = await h.toolOk(h.tokens.alpha, "stat", { path: "link-in-file" });
    expect(stat.size).toBe(5); // "plain" file
    const read = await h.toolOk(h.tokens.alpha, "read_file", { path: "link-in-file" });
    expect(read.content).toBe("plain");
    const listDir = await h.toolOk(h.tokens.alpha, "list_directory", { path: "link-in-dir" });
    expect(JSON.stringify(listDir)).toContain("in.txt");
  });

  it("HTTP reads through inside links work; public serving allows them", async () => {
    const res = await h.get(h.tokens.alpha, "link-in-file");
    expect(res.status).toBe(200);
    expect(res.body.toString()).toBe("plain");
    const pub = await h.pub(`/${h.keyAlpha}/link-in-file`);
    expect(pub.status).toBe(200);
    expect(pub.body.toString()).toBe("plain");
  });
});

describe("recursive delete and copy never follow symlinks", () => {
  it("recursive delete unlinks links; outside targets remain", async () => {
    fs.mkdirSync(path.join(h.rootAlpha, "delme"), { recursive: true });
    fs.writeFileSync(path.join(h.rootAlpha, "delme", "x.txt"), "x");
    fs.symlinkSync(path.join(h.outside, "secret.txt"), path.join(h.rootAlpha, "delme", "link-out"));
    fs.symlinkSync(path.join(h.rootAlpha, "plain.txt"), path.join(h.rootAlpha, "delme", "link-in"));
    await h.toolOk(h.tokens.alpha, "delete", { path: "delme", recursive: true });
    expect(fs.existsSync(path.join(h.rootAlpha, "delme"))).toBe(false);
    expect(fs.readFileSync(path.join(h.outside, "secret.txt"), "utf8")).toBe(OUTSIDE);
    expect(fs.existsSync(path.join(h.rootAlpha, "plain.txt"))).toBe(true);
  });

  it("recursive copy skips links that resolve outside, copies inside links as links", async () => {
    fs.mkdirSync(path.join(h.rootAlpha, "copysrc"), { recursive: true });
    fs.writeFileSync(path.join(h.rootAlpha, "copysrc", "a.txt"), "aaa");
    fs.symlinkSync(
      path.join(h.outside, "secret.txt"),
      path.join(h.rootAlpha, "copysrc", "link-out"),
    );
    fs.symlinkSync("a.txt", path.join(h.rootAlpha, "copysrc", "link-relative"));
    await h.toolOk(h.tokens.alpha, "copy", {
      from: "copysrc",
      to: "copydst",
      recursive: true,
    });
    expect(fs.existsSync(path.join(h.rootAlpha, "copydst", "a.txt"))).toBe(true);
    expect(fs.existsSync(path.join(h.rootAlpha, "copydst", "link-out"))).toBe(false);
    expect(fs.lstatSync(path.join(h.rootAlpha, "copydst", "link-relative")).isSymbolicLink()).toBe(
      true,
    );
    // the copied relative link still resolves inside the root
    const read = await h.toolOk(h.tokens.alpha, "read_file", {
      path: "copydst/link-relative",
    });
    expect(read.content).toBe("aaa");
    // nothing outside touched
    expect(fs.readFileSync(path.join(h.outside, "secret.txt"), "utf8")).toBe(OUTSIDE);
    await h.toolOk(h.tokens.alpha, "delete", { path: "copysrc", recursive: true });
    await h.toolOk(h.tokens.alpha, "delete", { path: "copydst", recursive: true });
  });

  it("a relative escape link via nested dirs is still contained", async () => {
    // realdir/esc -> ../../../outside
    fs.symlinkSync(path.join(h.outside, "secret.txt"), path.join(h.rootAlpha, "realdir", "esc"));
    const stat = await h.toolErr(h.tokens.alpha, "stat", { path: "realdir/esc" });
    expect(stat).toContain("not found");
    // via the in-link traversal: link-in-dir/esc resolves outside
    const via = await h.toolErr(h.tokens.alpha, "read_file", { path: "link-in-dir/esc" });
    expect(via).toContain("not found");
    expect(fs.readFileSync(path.join(h.outside, "secret.txt"), "utf8")).toBe(OUTSIDE);
    fs.unlinkSync(path.join(h.rootAlpha, "realdir", "esc"));
  });
});

describe("TOCTOU: a file swapped to an escape link during a read never leaks", () => {
  it("concurrent swap races never return outside content", async () => {
    fs.writeFileSync(path.join(h.outside, "race-secret.txt"), "RACE-SECRET");
    const target = path.join(h.rootAlpha, "race.txt");
    fs.writeFileSync(target, "safe-content");
    let leaked = false;
    let failed = 0;
    let ok = 0;
    for (let i = 0; i < 300; i++) {
      // ensure regular state
      try {
        fs.lstatSync(target);
        if (fs.lstatSync(target).isSymbolicLink()) fs.unlinkSync(target);
      } catch {
        fs.writeFileSync(target, "safe-content");
      }
      // schedule a swap that fires while the server is resolving/opening
      const swapTimer = setTimeout(() => {
        fs.unlinkSync(target);
        fs.symlinkSync(path.join(h.outside, "race-secret.txt"), target);
      }, 0);
      const res = await h.get(h.tokens.alpha, "race.txt");
      clearTimeout(swapTimer);
      if (res.status === 200) {
        ok++;
        if (res.body.toString().includes("RACE-SECRET")) leaked = true;
      } else {
        failed++;
      }
      // cleanup link state
      try {
        fs.unlinkSync(target);
      } catch {
        /* already regular or gone */
      }
    }
    expect(leaked).toBe(false);
    // Most races produce either the safe content or a NotFound - both fine.
    expect(ok + failed).toBe(300);
  });
});
