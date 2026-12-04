/** MIME type by file extension, used for downloads and MCP stat output. */

const MIME_TYPES: ReadonlyMap<string, string> = new Map([
  ["html", "text/html"],
  ["htm", "text/html"],
  ["css", "text/css"],
  ["csv", "text/csv"],
  ["js", "text/javascript"],
  ["mjs", "text/javascript"],
  ["json", "application/json"],
  ["txt", "text/plain"],
  ["md", "text/markdown"],
  ["xml", "application/xml"],
  ["png", "image/png"],
  ["jpg", "image/jpeg"],
  ["jpeg", "image/jpeg"],
  ["gif", "image/gif"],
  ["svg", "image/svg+xml"],
  ["webp", "image/webp"],
  ["ico", "image/x-icon"],
  ["pdf", "application/pdf"],
  ["wasm", "application/wasm"],
  ["zip", "application/zip"],
  ["gz", "application/gzip"],
  ["tar", "application/x-tar"],
  ["mp3", "audio/mpeg"],
  ["wav", "audio/wav"],
  ["mp4", "video/mp4"],
  ["webm", "video/webm"],
]);

const TEXT_TYPES = new Set([
  "text/html",
  "text/css",
  "text/csv",
  "text/javascript",
  "text/plain",
  "text/markdown",
  "application/json",
]);

export function mimeTypeFor(name: string): string {
  const base = name.split("/").pop() ?? name;
  const ext = base.includes(".") ? (base.split(".").pop() ?? "") : "";
  const type = MIME_TYPES.get(ext.toLowerCase());
  if (type === undefined) return "application/octet-stream";
  return TEXT_TYPES.has(type) ? `${type}; charset=utf-8` : type;
}
