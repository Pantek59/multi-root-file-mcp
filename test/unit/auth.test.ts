import { describe, expect, it } from "vitest";
import {
  parseBearerToken,
  publicKeyFingerprint,
  Authenticator,
  PublicKeys,
  hashToken,
} from "../../src/auth.js";
import { buildRoot } from "../helpers.js";
import type { ConfigRoot } from "../../src/config.js";

function fakeRoot(name: string, token: string, publicKey?: string): ConfigRoot {
  const built = buildRoot({ name, dir: "/tmp", publicKey });
  const digest = Buffer.from(hashToken(token).slice("sha256:".length), "hex");
  return { ...built.context, tokenHash: `sha256:${digest.toString("hex")}`, tokenDigest: digest };
}

describe("parseBearerToken", () => {
  it("accepts exactly 'Bearer <token>'", () => {
    expect(parseBearerToken("Bearer abc123")).toBe("abc123");
  });
  it.each([
    [undefined, "missing"],
    ["", "empty"],
    ["Bearer", "no space"],
    ["Bearer ", "empty token"],
    ["bearer abc", "wrong scheme case"],
    ["Basic abc", "wrong scheme"],
    ["Bearer abc\tx", "tab inside"],
  ])("rejects %s (%s)", (v) => {
    expect(parseBearerToken(v)).toBeNull();
  });
});

describe("Authenticator", () => {
  const tokenA = "mcp_token-a";
  const tokenB = "mcp_token-b";
  const roots = [fakeRoot("team-a", tokenA), fakeRoot("team-b", tokenB)];
  const auth = new Authenticator(roots);

  it("maps each token to exactly its root", () => {
    const ctxA = auth.authenticate(`Bearer ${tokenA}`);
    expect(ctxA?.rootName).toBe("team-a");
    const ctxB = auth.authenticate(`Bearer ${tokenB}`);
    expect(ctxB?.rootName).toBe("team-b");
  });

  it("returns null for unknown tokens (never a close match)", () => {
    expect(auth.authenticate("Bearer nope")).toBeNull();
    expect(auth.authenticate(undefined)).toBeNull();
    expect(auth.authenticate("Bearer ")).toBeNull();
  });

  it("exposes only that root's data in the context", () => {
    const ctx = auth.authenticate(`Bearer ${tokenA}`);
    expect(ctx).toEqual({
      rootName: "team-a",
      rootRealPath: roots[0]?.rootRealPath,
      permissions: roots[0]?.permissions,
      deniedGlobs: [],
    });
  });
});

describe("PublicKeys", () => {
  const keyA = "AAAAAAAAAAAAAAAAAAAAAAAA";
  const keyB = "BBBBBBBBBBBBBBBBBBBBBBBB";
  const keys = new PublicKeys([fakeRoot("team-a", "t", keyA), fakeRoot("team-b", "t", keyB)]);

  it("looks up keys (no early break: every key is compared)", () => {
    expect(keys.lookup(keyA)).toBe("team-a");
    expect(keys.lookup(keyB)).toBe("team-b");
  });

  it.each([
    ["unknown key of same length", "CCCCCCCCCCCCCCCCCCCCCCCC"],
    ["bearer token format", "mcp_should-not-work"],
    ["key with + or /", "AA+AA/AAAAAAAAAAAAAAAAAAA"],
    ["empty-ish", ""],
  ])("rejects %s", (_label, presented) => {
    expect(keys.lookup(presented)).toBeNull();
  });

  it("rejects base64 with '=' padding", () => {
    expect(keys.lookup("AAAAAA==")).toBeNull();
  });
});

describe("fingerprint", () => {
  it("is 4 hex chars and different for different keys", () => {
    const a = publicKeyFingerprint("some-key-value");
    const b = publicKeyFingerprint("other-key-value");
    expect(a).toMatch(/^[0-9a-f]{4}$/);
    expect(b).toMatch(/^[0-9a-f]{4}$/);
    expect(a).not.toBe(b);
    expect(publicKeyFingerprint("some-key-value")).toBe(a); // deterministic
  });
});
