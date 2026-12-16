/**
 * Static Bearer token authentication (brief sections 4 and 7).
 *
 * A token maps to exactly one root. Tokens are compared via SHA-256 digests
 * with crypto.timingSafeEqual; every configured root is always examined (no
 * early exit that could leak timing information about which root matched).
 */
import { createHash, timingSafeEqual } from "node:crypto";
import type { ConfigRoot } from "./config.js";
import type { Permission } from "./config.js";

export interface AuthContext {
  rootName: string;
  rootRealPath: string;
  permissions: ReadonlySet<Permission>;
  deniedGlobs: readonly string[];
}

export function hashToken(token: string): string {
  return `sha256:${createHash("sha256").update(token, "utf8").digest("hex")}`;
}

/** Short fingerprint of a public key for audit logs (first 4 hex of its SHA-256). */
export function publicKeyFingerprint(publicKey: string): string {
  return createHash("sha256").update(publicKey, "utf8").digest("hex").slice(0, 4);
}

function constantTimeMatch(token: string, roots: readonly ConfigRoot[]): ConfigRoot | null {
  const digest = createHash("sha256").update(token, "utf8").digest(); // 32 bytes
  const expected = 32;
  let match: ConfigRoot | null = null;
  // Always compare against every root: identical work whether an entry matches
  // on the first or the last position.
  for (const root of roots) {
    const candidate = root.tokenDigest ?? Buffer.alloc(expected);
    let ok = false;
    if (candidate.length === expected) {
      ok = timingSafeEqual(digest, candidate);
    }
    if (ok && match === null) match = root;
  }
  return match;
}

export class Authenticator {
  constructor(private readonly roots: readonly ConfigRoot[]) {
    this.roots = roots;
  }

  /**
   * Authenticate an Authorization header value ("Bearer <token>").
   * Returns the root context, or null for missing/malformed/unknown tokens.
   * Never reveals which check failed.
   */
  authenticate(authorizationHeader: string | undefined): AuthContext | null {
    const token = parseBearerToken(authorizationHeader);
    if (token === null) return null;
    const root = constantTimeMatch(token, this.roots);
    if (root === null) return null;
    return {
      rootName: root.name,
      rootRealPath: root.rootRealPath,
      permissions: root.permissions,
      deniedGlobs: root.deniedGlobs,
    };
  }
}

/** Strict Bearer parser: exactly "Bearer " + non-empty token, no extras. */
export function parseBearerToken(header: string | undefined): string | null {
  if (header === undefined || !header.startsWith("Bearer ")) return null;
  const token = header.slice("Bearer ".length);
  if (token.length === 0 || /\s/.test(token)) return null;
  return token;
}

// ---------------------------------------------------------------------------
// Public-key lookup (public read-only file server, section 7)
// ---------------------------------------------------------------------------

export class PublicKeys {
  private readonly entries: readonly { rootName: string; bytes: Buffer }[];
  /** Human-friendly aliases: enumerable by design, so a plain map is enough. */
  private readonly aliases: ReadonlyMap<string, string>;

  constructor(roots: readonly ConfigRoot[]) {
    // Decoded once; comparison happens on bytes, not strings.
    this.entries = roots
      .filter((r) => r.publicKey !== undefined)
      .map((r) => ({
        rootName: r.name,
        bytes: Buffer.from(r.publicKey as string, "base64url"),
      }));
    this.aliases = new Map(
      roots
        .filter((r) => r.publicAlias !== undefined)
        .map((r) => [r.publicAlias as string, r.name] as const),
    );
  }

  /**
   * Constant-time lookup: every configured key is compared to the presented
   * one (same cost whether or not a key matches). Aliases are resolved only
   * when no key matches. Returns the root name, or null for unknown values.
   */
  lookup(presented: string): string | null {
    const presentedDecoded = decodeKey(presented);
    const target = presentedDecoded ?? Buffer.alloc(0);
    let match: string | null = null;
    for (const entry of this.entries) {
      // A length mismatch is a non-match; we still visit every entry.
      const ok = entry.bytes.length === target.length && timingSafeEqual(target, entry.bytes);
      if (ok) match = entry.rootName;
    }
    if (match !== null) return match;
    return this.aliases.get(presented) ?? null;
  }
}

function decodeKey(key: string): Buffer | null {
  if (!/^[A-Za-z0-9_-]+$/.test(key)) return null;
  try {
    const decoded = Buffer.from(key, "base64url");
    if (decoded.length === 0) return null;
    return decoded;
  } catch {
    return null;
  }
}
