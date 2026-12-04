/**
 * ETag for file content, documented as a *weak identifier*:
 *   "size-mtimeMs"  (string form, served quoted: `"1234-1712345678901"`)
 *
 * It is NOT a content hash: a file whose size and mtime are unchanged is
 * assumed to have identical content. The same function is used by the MCP
 * tools and the HTTP endpoints (sections 6 and 8 of the brief). The stat shape
 * is structural to keep this module free of fs imports.
 */
export interface StatLike {
  size: number;
  mtimeMs: number;
}

export function etagFromStats(stat: StatLike): string {
  return `"${stat.size}-${stat.mtimeMs}"`;
}

export function etagFor(size: number, mtimeMs: number): string {
  return `"${size}-${mtimeMs}"`;
}

/** Parse an ETag: tolerate the Weak/ prefix and surrounding quotes. */
export function parseEtag(value: string): string {
  let v = value.trim();
  if (v.startsWith("W/") || v.startsWith("w/")) v = v.slice(2);
  if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) {
    v = v.slice(1, -1);
  }
  return v;
}

export function formatEtag(value: string): string {
  return value.startsWith('"') ? value : `"${value}"`;
}

/** Compare an If-Match style value (possibly a list, possibly `*`) to current etag. */
export function etagMatches(ifMatchValue: string, current: string): boolean {
  const cur = parseEtag(current);
  for (const part of ifMatchValue.split(",")) {
    const candidate = part.trim();
    if (candidate === "*") return true;
    if (parseEtag(candidate) === cur) return true;
  }
  return false;
}
