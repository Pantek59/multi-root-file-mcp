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

function fakeRoot(
  name: string,
  token: string,
  publicKey?: string,
  publicAlias?: string,
): ConfigRoot {
  const built = buildRoot({ name, dir: "/tmp", publicKey, publicAlias });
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

describe("PublicKeys alias lookup", () => {
  const keyA = "AAAAAAAAAAAAAAAAAAAAAAAA";
  const keyB = "BBBBBBBBBBBBBBBBBBBBBBBB";
  const keys = new PublicKeys([
    fakeRoot("team-a", "t", keyA, "team-a"),
    fakeRoot("team-b", "t", keyB, "team-b"),
  ]);

  it("still resolves keys when aliases are configured", () => {
    expect(keys.lookup(keyA)).toBe("team-a");
    expect(keys.lookup(keyB)).toBe("team-b");
  });

  it("resolves a configured alias to its root", () => {
    expect(keys.lookup("team-a")).toBe("team-a");
    expect(keys.lookup("team-b")).toBe("team-b");
  });

  it.each([
    ["unknown alias", "no-such-team"],
    ["uppercase variant of an alias", "Team-A"],
    ["key-length value that is neither key nor alias", "CCCCCCCCCCCCCCCCCCCCCCCC"],
    ["empty alias", ""],
  ])("rejects %s", (_label, presented) => {
    expect(keys.lookup(presented)).toBeNull();
  });
});

describe("PublicKeys host routing (subdomain hosting)", () => {
  const keyA = "AAAAAAAAAAAAAAAAAAAAAAAA";
  const roots = [fakeRoot("team-a", "t", keyA, "team-a"), fakeRoot("team-b", "t")];

  it("routes the exact <alias>.<hostSuffix> host to its root", () => {
    const keys = new PublicKeys(roots, "apps.test");
    expect(keys.matchHost("team-a.apps.test")).toEqual({ routed: true, rootName: "team-a" });
  });

  it("matches the host case-insensitively", () => {
    const keys = new PublicKeys(roots, "apps.test");
    expect(keys.matchHost("TEAM-A.Apps.Test")).toEqual({ routed: true, rootName: "team-a" });
  });

  it("routes any other host under the suffix as a 404 miss (no root)", () => {
    const keys = new PublicKeys(roots, "apps.test");
    expect(keys.matchHost("nope.apps.test")).toEqual({ routed: true, rootName: null });
    expect(keys.matchHost("apps.test")).toEqual({ routed: true, rootName: null });
  });

  it("deep subdomains under the suffix are routed misses too", () => {
    const keys = new PublicKeys(roots, "apps.test");
    expect(keys.matchHost("a.b.apps.test")).toEqual({ routed: true, rootName: null });
  });

  it("does not route hosts that merely share a label boundary", () => {
    const keys = new PublicKeys(roots, "apps.test");
    expect(keys.matchHost("notapps.test")).toEqual({ routed: false, rootName: null });
    expect(keys.matchHost("main.test")).toEqual({ routed: false, rootName: null });
  });

  it("routes nothing when no suffix is configured", () => {
    const keys = new PublicKeys(roots);
    expect(keys.matchHost("team-a.apps.test")).toEqual({ routed: false, rootName: null });
    expect(keys.matchHost("apps.test")).toEqual({ routed: false, rootName: null });
  });

  it("treats an empty hostname as not routed", () => {
    const keys = new PublicKeys(roots, "apps.test");
    expect(keys.matchHost("")).toEqual({ routed: false, rootName: null });
  });
});

describe("PublicKeys main-origin exemption (subdomain hosting)", () => {
  const keyA = "AAAAAAAAAAAAAAAAAAAAAAAA";
  const roots = [fakeRoot("team-a", "t", keyA, "team-a"), fakeRoot("team-b", "t")];

  it("keeps the main origin on key/alias path dispatch even inside the suffix", () => {
    const keys = new PublicKeys(roots, "pantek.test", "doa.pantek.test");
    expect(keys.matchHost("doa.pantek.test")).toEqual({ routed: false, rootName: null });
  });

  it("still routes alias subdomains and 404-misses other subdomains", () => {
    const keys = new PublicKeys(roots, "pantek.test", "doa.pantek.test");
    expect(keys.matchHost("team-a.pantek.test")).toEqual({ routed: true, rootName: "team-a" });
    expect(keys.matchHost("other.pantek.test")).toEqual({ routed: true, rootName: null });
  });

  it("exempts the main host even when it equals the suffix", () => {
    const keys = new PublicKeys(roots, "main.test", "main.test");
    expect(keys.matchHost("main.test")).toEqual({ routed: false, rootName: null });
    expect(keys.matchHost("team-a.main.test")).toEqual({ routed: true, rootName: "team-a" });
    expect(keys.matchHost("other.main.test")).toEqual({ routed: true, rootName: null });
  });

  it("lets an explicit alias host shadow the main host (alias lookup first)", () => {
    const keys = new PublicKeys(
      [fakeRoot("team-a", "t", keyA, "doa"), fakeRoot("team-b", "t")],
      "pantek.test",
      "doa.pantek.test",
    );
    expect(keys.matchHost("doa.pantek.test")).toEqual({ routed: true, rootName: "team-a" });
  });

  it("treats the exemption case-insensitively", () => {
    const keys = new PublicKeys(roots, "pantek.test", "Doa.Pantek.Test");
    expect(keys.matchHost("DOA.PANTEK.TEST")).toEqual({ routed: false, rootName: null });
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
