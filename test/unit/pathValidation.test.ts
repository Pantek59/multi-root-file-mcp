import { afterEach, beforeEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import { SafeFs } from "../../src/safeFs.js";
import { FsError } from "../../src/errors.js";
import { makeBaseDir } from "../helpers.js";

let base: string;
const cleanup = (): void => {
  fs.rmSync(base, { recursive: true, force: true });
};

beforeEach(() => {
  base = makeBaseDir("validate");
});
afterEach(cleanup);

function sf(deniedGlobs: string[] = []): SafeFs {
  return new SafeFs(fs.realpathSync(base), deniedGlobs);
}

const expectInvalid = (fn: () => unknown, contains?: string): void => {
  try {
    fn();
    expect.unreachable("expected InvalidPath");
  } catch (err) {
    expect(err).toBeInstanceOf(FsError);
    if (err instanceof FsError) {
      expect(err.kind).toBe("InvalidPath");
      if (contains) expect(err.message).toContain(contains);
    }
  }
};

describe("safeFs.validateRel", () => {
  it("accepts normal paths and strips leading slashes/dots segments", () => {
    expect(sf().validateRel("docs/readme.md")).toBe("docs/readme.md");
    expect(sf().validateRel("/docs/readme.md")).toBe("docs/readme.md");
    expect(sf().validateRel("docs//readme.md")).toBe("docs/readme.md");
    expect(sf().validateRel("docs/./readme.md")).toBe("docs/readme.md");
    expect(sf().validateRel("docs/readme.md/")).toBe("docs/readme.md");
    expect(sf().validateRel("")).toBe("");
    expect(sf().validateRel(".")).toBe("");
    expect(sf().validateRel("/")).toBe("");
    expect(sf().validateRel("./")).toBe("");
    expect(sf().validateRel("a/.b")).toBe("a/.b");
    expect(sf().validateRel("unicode-ä")).toBe("unicode-ä");
  });

  it("rejects any .. segment", () => {
    expectInvalid(() => sf().validateRel("../x"));
    expectInvalid(() => sf().validateRel("a/../../x"));
    expectInvalid(() => sf().validateRel(".."));
    expectInvalid(() => sf().validateRel("a/../b"));
  });

  it("rejects backslashes anywhere", () => {
    expectInvalid(() => sf().validateRel("a\\b"));
    expectInvalid(() => sf().validateRel("..\\x"));
    expectInvalid(() => sf().validateRel("..\\"));
  });

  it("rejects NUL bytes and drive letters", () => {
    expectInvalid(() => sf().validateRel("a\u0000b"));
    expectInvalid(() => sf().validateRel("C:"));
    expectInvalid(() => sf().validateRel("C:\\x"));
    expectInvalid(() => sf().validateRel("a/d:x"));
  });

  it("rejects overlong paths and segments", () => {
    expectInvalid(() => sf().validateRel("a".repeat(1025)));
    expectInvalid(() => sf().validateRel(`${"a".repeat(256)}/b`));
    // boundary: three max segments fit into the limit
    const ok = `${"a".repeat(255)}/${"a".repeat(255)}/${"a".repeat(255)}`;
    expect(ok.length).toBe(767);
    expect(sf().validateRel(ok)).toBe(ok);
    // boundary: exceeding the total length with valid segments fails
    const tooLong = `x/${"a".repeat(255)}/${"b".repeat(255)}/${"c".repeat(255)}/${"d".repeat(255)}`;
    expect(tooLong.length).toBe(1025);
    expectInvalid(() => sf().validateRel(tooLong));
  });

  it("keeps NFC normalization to denied matching only (no disk writes here)", () => {
    // "café" composed vs decomposed are different strings; validation must not
    // alter the name on disk.
    const nfd = "cafe\u0301";
    expect(sf().validateRel(nfd)).toBe(nfd);
  });

  it("matches denied globs with dot:true, NFC, basename rule and ancestors", () => {
    const s = sf([".git/**", ".env", "private"]);
    expect(s.isDenied(".git/config")).toBe(true);
    expect(s.isDenied(".git")).toBe(true);
    expect(s.isDenied(".env")).toBe(true);
    expect(s.isDenied("sub/.env")).toBe(true); // slash-free plain name denies any depth
    expect(s.isDenied(".envx")).toBe(false); // but only exact basenames
    expect(s.isDenied("private")).toBe(true);
    expect(s.isDenied("private/x")).toBe(true);
    expect(s.isDenied("privatex")).toBe(false);
    expect(s.isDenied("data/keep.md")).toBe(false);
  });

  it("does not match a denied ancestor that is not a real ancestor", () => {
    const s = sf(["a/b/**"]);
    expect(s.isDenied("a/b/c")).toBe(true);
    expect(s.isDenied("a/bx")).toBe(false);
    expect(s.isDenied("a/b2/c")).toBe(false);
  });
});
