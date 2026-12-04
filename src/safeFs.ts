/**
 * safeFs - the single filesystem boundary (brief section 8).
 *
 * Every surface (MCP tools, /files endpoint, public file server) goes through
 * this module. No other module may use `fs` with user-supplied paths; a lint
 * rule and a grep test enforce it.
 *
 * Safety model:
 *  - Inputs are root-relative POSIX paths validated by validateRel(): no "..",
 *    no backslashes, no NUL, bounded path/segment length, no drive letters.
 *  - Existing targets are realpath'd and must equal the stored root realpath
 *    or live beneath it (prefix compared WITH the separator, so a sibling
 *    directory such as /data/team-ab never matches /data/team-a). Escapes are
 *    reported as NotFound - never as "outside the root".
 *  - Symlinks are followed only while they resolve inside the root; loops are
 *    bounded. Operations then act on the canonical location.
 *  - denied globs (picomatch, dot:true, NFC-normalised; also matched against
 *    every ancestor directory) make paths non-existent for reads and refuse
 *    writes.
 *  - Writes go through temp files in the target directory (same filesystem),
 *    fsync'd, then commit via link() (create-only, race-safe) or rename()
 *    (atomic replace). No /tmp is required.
 *  - TOCTOU narrowing: opens use O_NOFOLLOW where available and fstat
 *    (dev/ino) is compared against the lstat taken during resolution.
 *  - Errors are typed (see errors.ts) and only ever mention root-relative
 *    paths.
 */
import { promises as fsp } from "node:fs";
import { constants as fsConstants } from "node:fs";
import type { FileHandle } from "node:fs/promises";
import type { Stats } from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import picomatch from "picomatch";
import { FsError, fsError, relForMessage } from "./errors.js";
import { etagFor } from "./etag.js";

const O_NOFOLLOW = fsConstants.O_NOFOLLOW ?? 0;
const O_CREAT = fsConstants.O_CREAT;
const O_EXCL = fsConstants.O_EXCL;
const O_WRONLY = fsConstants.O_WRONLY;
const O_RDONLY = fsConstants.O_RDONLY;

export const MAX_PATH_LENGTH = 1024;
export const MAX_SEGMENT_LENGTH = 255;
const MAX_SYMLINK_HOPS = 8;
/** Hard cap on entries visited by recursive walks (list, delete, copy). */
const MAX_WALK_ENTRIES = 100_000;
const MAX_WALK_DEPTH = 128;
/**
 * Temp files are created in the target directory (atomic rename needs the
 * same filesystem). This exact shape is hidden from listings; it is not
 * intended for user files (any other dotfile is visible).
 */
const TEMP_PREFIX = ".mcpfs-tmp-";
const TEMP_PATTERN = /^\.mcpfs-tmp-[0-9a-f]{24}$/;

export type EntryType = "file" | "directory";

export interface Entry {
  name: string;
  path: string;
  type: EntryType;
  size: number;
  modifiedMs: number;
}

export interface StatInfo {
  type: EntryType;
  size: number;
  modifiedMs: number;
  /** Files only: weak identifier, quoted form "<size>-<mtimeMs>". */
  etag?: string;
}

export interface ReadFileResult {
  content: string;
  encoding: "utf8" | "base64";
  size: number;
  modifiedMs: number;
  etag: string;
}

export interface OpenReadStreamResult {
  handle: FileHandle;
  size: number;
  modifiedMs: number;
  etag: string;
  /** Root-relative path of the resolved (canonical) location. */
  realRel: string;
}

export interface WriteTarget {
  /** Handle of the open temp file in the target directory. */
  handle: FileHandle;
  /** Root-relative target path. */
  rel: string;
  /** Fsync, then commit atomically; removes the temp file. */
  commit(): Promise<void>;
  /** Close and remove the temp file (leaves the target untouched). */
  abort(): Promise<void>;
}

interface ResolvedPath {
  abs: string;
  realRel: string;
  st: Stats;
}

type GlobMatcher = (p: string) => boolean;

// ---------------------------------------------------------------------------
// error helpers (mapping errno -> typed errors lives in ONE place)
// ---------------------------------------------------------------------------

function notFound(rel: string): FsError {
  return fsError("NotFound", `not found: ${relForMessage(rel)}`, rel);
}

function denied(rel: string): FsError {
  return fsError(
    "PermissionDenied",
    `permission denied by server policy: ${relForMessage(rel)}`,
    rel,
  );
}

function isErrno(err: unknown): err is NodeJS.ErrnoException {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    typeof (err as { code?: unknown }).code === "string"
  );
}

/** Map an errno-style error to a typed FsError (or a generic Error for 500s). */
function toFsError(err: unknown, rel: string): Error {
  if (err instanceof FsError) return err;
  if (isErrno(err)) {
    switch (err.code) {
      case "ENOENT":
      case "ENOTDIR":
      case "ELOOP":
      case "ESTALE":
        return notFound(rel);
      case "EACCES":
      case "EPERM":
        return fsError("PermissionDenied", `permission denied: ${relForMessage(rel)}`, rel);
      case "EEXIST":
        return fsError("AlreadyExists", `already exists: ${relForMessage(rel)}`, rel);
      case "EISDIR":
        return fsError("NotADirectory", `is a directory: ${relForMessage(rel)}`, rel);
      case "ENOTEMPTY":
        return fsError("NotEmpty", `not empty: ${relForMessage(rel)}`, rel);
      case "ENAMETOOLONG":
        return fsError("InvalidPath", "invalid path: name too long", rel);
      case "EMFILE":
      case "ENFILE":
      case "ENOSPC":
      case "EDQUOT":
      case "EIO":
      case "EBUSY":
        return new Error(`filesystem error (${err.code ?? "unknown"})`);
      default:
        return new Error(`filesystem error (${err.code ?? "unknown"})`);
    }
  }
  if (err instanceof Error) return err;
  return new Error("filesystem error");
}

export class SafeFs {
  private readonly root: string;
  private readonly matchers: readonly GlobMatcher[];
  /** Glob patterns that are a slash-free, wildcard-free file name: ".env". */
  private readonly plainBasenames: ReadonlySet<string>;

  constructor(rootRealPath: string, deniedGlobs: readonly string[] = []) {
    this.root = rootRealPath;
    // NFC-normalise globs so matching is stable without altering on-disk names
    // (NFC is applied for denied-glob matching only, per brief section 8).
    this.matchers = deniedGlobs.map((g) => picomatch(g.normalize("NFC"), { dot: true }));
    // A pattern like ".env" (no slash, no glob magic) is treated as a file
    // NAME: it denies that basename at any depth - the intuitive and more
    // restrictive reading. Patterns with '/' or glob magic keep their normal
    // picomatch semantics (".git/**" stays root-anchored).
    this.plainBasenames = new Set(
      deniedGlobs
        .filter((g) => !g.includes("/") && !/[?*[\]{}()!]/.test(g))
        .map((g) => g.normalize("NFC")),
    );
  }

  private deniedPath(rel: string): boolean {
    const nfc = rel.normalize("NFC");
    for (const matcher of this.matchers) {
      if (matcher(nfc)) return true;
    }
    const base = nfc.slice(nfc.lastIndexOf("/") + 1);
    return this.plainBasenames.has(base);
  }

  /** Denied if the rel path itself or any ancestor directory matches a glob. */
  isDenied(rel: string): boolean {
    if (this.matchers.length === 0 || rel === "") return false;
    const nfc = rel.normalize("NFC");
    // A denied directory denies everything beneath it as well.
    if (this.deniedPath(nfc)) return true;
    let idx = nfc.indexOf("/", 1);
    while (idx !== -1) {
      if (this.deniedPath(nfc.slice(0, idx))) return true;
      idx = nfc.indexOf("/", idx + 1);
    }
    return false;
  }

  // -------------------------------------------------------------------------
  // path validation
  // -------------------------------------------------------------------------

  /** Validate and normalise a root-relative path ("" means the root). */
  validateRel(input: string): string {
    if (typeof input !== "string") {
      throw fsError("InvalidPath", "invalid path: must be a string");
    }
    if (input.includes("\\")) {
      throw fsError("InvalidPath", "invalid path: backslashes are not allowed");
    }
    if (input.includes("\u0000")) {
      throw fsError("InvalidPath", "invalid path: NUL byte in path");
    }
    if (input.length === 0 || input === ".") return "";
    if (input.length > MAX_PATH_LENGTH) {
      throw fsError("InvalidPath", `invalid path: exceeds ${MAX_PATH_LENGTH} characters`);
    }
    let s = input;
    while (s.startsWith("/")) s = s.slice(1);
    if (s === "" || s === ".") return "";
    const out: string[] = [];
    for (const seg of s.split("/")) {
      if (seg === "" || seg === ".") continue;
      if (seg === "..") {
        throw fsError("InvalidPath", "invalid path: '..' segments are not allowed");
      }
      if (seg.length > MAX_SEGMENT_LENGTH) {
        throw fsError(
          "InvalidPath",
          `invalid path: segment exceeds ${MAX_SEGMENT_LENGTH} characters`,
        );
      }
      if (/^[A-Za-z]:/.test(seg)) {
        throw fsError("InvalidPath", "invalid path: drive letters are not allowed");
      }
      out.push(seg);
    }
    return out.length > 0 ? out.join("/") : "";
  }

  private absFor(rel: string): string {
    return rel === "" ? this.root : this.root + path.sep + rel;
  }

  private relOfReal(real: string): string {
    return real === this.root ? "" : real.slice(this.root.length + 1);
  }

  private async realpathInRoot(abs: string, userRel: string): Promise<string> {
    let real: string;
    try {
      real = await fsp.realpath(abs);
    } catch (err) {
      throw toFsError(err, userRel);
    }
    if (real !== this.root && !real.startsWith(this.root + path.sep)) {
      throw notFound(userRel);
    }
    return real;
  }

  /**
   * Resolve absIn to its canonical final target, following symlinks only
   * while they resolve inside the root. Loop-bounded. Denial checks are done
   * by callers (read semantics: NotFound; write semantics: PermissionDenied).
   */
  private async resolveFinal(absIn: string, userRel: string): Promise<ResolvedPath> {
    let abs = absIn;
    for (let hop = 0; hop <= MAX_SYMLINK_HOPS; hop++) {
      let real: string;
      try {
        real = await fsp.realpath(abs);
      } catch (err) {
        throw toFsError(err, userRel);
      }
      if (real !== this.root && !real.startsWith(this.root + path.sep)) {
        throw notFound(userRel);
      }
      let st: Stats;
      try {
        st = await fsp.lstat(real);
      } catch (err) {
        throw toFsError(err, userRel);
      }
      if (!st.isSymbolicLink()) {
        return { abs: real, realRel: this.relOfReal(real), st };
      }
      abs = real; // canonical path of the link itself; follow again
    }
    throw fsError("NotFound", `not found: ${relForMessage(userRel)}`, userRel);
  }

  private static parentRel(rel: string): string {
    const idx = rel.lastIndexOf("/");
    return idx === -1 ? "" : rel.slice(0, idx);
  }

  private static lastSegment(rel: string): string {
    const idx = rel.lastIndexOf("/");
    return idx === -1 ? rel : rel.slice(idx + 1);
  }

  private static isDirStat(st: Stats | undefined): st is Stats {
    return st !== undefined && st.isDirectory();
  }

  // -------------------------------------------------------------------------
  // stat / list (read semantics: denied == not found)
  // -------------------------------------------------------------------------

  /** Stat an entry; null when it does not exist, is denied, or escapes. */
  async statEntry(rel: string): Promise<StatInfo | null> {
    const clean = this.validateRel(rel);
    if (this.isDenied(clean)) return null;
    let resolved: ResolvedPath;
    try {
      resolved = await this.resolveFinal(this.absFor(clean), clean);
    } catch (err) {
      if (err instanceof FsError && err.kind === "NotFound") return null;
      throw err;
    }
    if (this.isDenied(resolved.realRel)) return null;
    if (resolved.st.isDirectory()) {
      return { type: "directory", size: 0, modifiedMs: resolved.st.mtimeMs };
    }
    if (resolved.st.isFile()) {
      return {
        type: "file",
        size: resolved.st.size,
        modifiedMs: resolved.st.mtimeMs,
        etag: etagFor(resolved.st.size, resolved.st.mtimeMs),
      };
    }
    return null; // fifos, sockets, devices are invisible
  }

  async listDirectory(
    rel: string,
    opts: { recursive?: boolean; maxEntries?: number } = {},
  ): Promise<{ entries: Entry[]; truncated: boolean }> {
    const clean = this.validateRel(rel);
    if (this.isDenied(clean)) throw notFound(clean);
    const resolved = await this.resolveFinal(this.absFor(clean), clean);
    if (this.isDenied(resolved.realRel)) throw notFound(clean);
    if (!resolved.st.isDirectory()) {
      throw fsError("NotADirectory", `${relForMessage(clean)} is not a directory`, clean);
    }
    const recursive = opts.recursive === true;
    const maxEntries = Math.max(1, Math.floor(opts.maxEntries ?? 1000));
    const entries: Entry[] = [];
    let truncated = false;

    interface QueueItem {
      abs: string;
      rel: string;
      depth: number;
    }
    const queue: QueueItem[] = [{ abs: resolved.abs, rel: clean, depth: 0 }];

    while (queue.length > 0) {
      const item = queue.shift();
      if (item === undefined) break;
      let dirents: import("node:fs").Dirent[];
      try {
        dirents = await fsp.readdir(item.abs, { withFileTypes: true });
      } catch (err) {
        throw toFsError(err, item.rel);
      }
      dirents.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const dirent of dirents) {
        if (entries.length >= maxEntries) {
          truncated = true;
          queue.length = 0;
          break;
        }
        if (entries.length >= MAX_WALK_ENTRIES || queue.length + 1 > MAX_WALK_ENTRIES) {
          truncated = true;
          queue.length = 0;
          break;
        }
        if (TEMP_PATTERN.test(dirent.name)) continue;
        const childRel = item.rel === "" ? dirent.name : `${item.rel}/${dirent.name}`;
        if (this.isDenied(childRel)) continue;
        const childAbs = path.join(item.abs, dirent.name);
        let st: Stats;
        try {
          st = await fsp.lstat(childAbs);
        } catch {
          continue; // vanished mid-listing
        }
        if (st.isSymbolicLink()) {
          let real: string;
          try {
            real = await fsp.realpath(childAbs);
          } catch {
            continue; // dangling
          }
          if (real !== this.root && !real.startsWith(this.root + path.sep)) {
            continue; // links outside the root are invisible
          }
          const resolvedRel = this.relOfReal(real);
          if (this.isDenied(resolvedRel)) continue;
          let targetSt: Stats;
          try {
            targetSt = await fsp.lstat(real);
          } catch {
            continue;
          }
          // Do not descend into symlinked directories even when they resolve
          // inside: prevents cycles and duplicate subtrees.
          if (targetSt.isDirectory()) {
            entries.push({
              name: dirent.name,
              path: childRel,
              type: "directory",
              size: 0,
              modifiedMs: targetSt.mtimeMs,
            });
          } else if (targetSt.isFile()) {
            entries.push({
              name: dirent.name,
              path: childRel,
              type: "file",
              size: targetSt.size,
              modifiedMs: targetSt.mtimeMs,
            });
          }
          continue;
        }
        if (st.isDirectory()) {
          entries.push({
            name: dirent.name,
            path: childRel,
            type: "directory",
            size: 0,
            modifiedMs: st.mtimeMs,
          });
          if (recursive) {
            if (item.depth + 1 > MAX_WALK_DEPTH) {
              truncated = true;
              queue.length = 0;
              break;
            }
            queue.push({ abs: childAbs, rel: childRel, depth: item.depth + 1 });
          }
        } else if (st.isFile()) {
          entries.push({
            name: dirent.name,
            path: childRel,
            type: "file",
            size: st.size,
            modifiedMs: st.mtimeMs,
          });
        }
        // Other node types (fifo, socket, device) are invisible.
      }
    }
    return { entries, truncated };
  }

  // -------------------------------------------------------------------------
  // read
  // -------------------------------------------------------------------------

  async readFile(
    rel: string,
    opts: { encoding?: "utf8" | "base64"; maxBytes: number },
  ): Promise<ReadFileResult> {
    const opened = await this.openReadStream(rel, opts.maxBytes);
    try {
      let buf: Buffer;
      try {
        buf = await opened.handle.readFile();
      } catch (err) {
        throw toFsError(err, rel);
      }
      if (buf.length > opts.maxBytes) {
        throw fsError(
          "TooLarge",
          `${relForMessage(rel)} exceeds the size limit of ${opts.maxBytes} bytes`,
          rel,
        );
      }
      let content: string;
      if (opts.encoding === "base64") {
        content = buf.toString("base64");
      } else {
        const decoder = new TextDecoder("utf-8", { fatal: true });
        try {
          content = decoder.decode(buf);
        } catch {
          throw fsError(
            "Conflict",
            `${relForMessage(rel)} is not valid UTF-8; read it with encoding "base64"`,
            rel,
          );
        }
      }
      return {
        content,
        encoding: opts.encoding ?? "utf8",
        size: buf.length,
        modifiedMs: opened.modifiedMs,
        etag: opened.etag,
      };
    } finally {
      await opened.handle.close().catch(() => undefined);
    }
  }

  /**
   * Open a regular file for streaming reads (MCP readFile and HTTP GET/HEAD).
   * O_NOFOLLOW + fstat(dev/ino) check narrows swap races. Caller closes handle.
   */
  async openReadStream(rel: string, maxBytes?: number): Promise<OpenReadStreamResult> {
    const clean = this.validateRel(rel);
    if (this.isDenied(clean)) throw notFound(clean);
    const resolved = await this.resolveFinal(this.absFor(clean), clean);
    if (this.isDenied(resolved.realRel)) throw notFound(clean);
    if (!resolved.st.isFile()) {
      throw fsError("NotAFile", `${relForMessage(clean)} is not a regular file`, clean);
    }
    if (maxBytes !== undefined && resolved.st.size > maxBytes) {
      throw fsError(
        "TooLarge",
        `${relForMessage(clean)} exceeds the size limit of ${maxBytes} bytes`,
        clean,
      );
    }
    let handle: FileHandle;
    try {
      handle = await fsp.open(resolved.abs, O_RDONLY | O_NOFOLLOW, 0);
    } catch (err) {
      throw toFsError(err, clean);
    }
    try {
      const fst = await handle.stat();
      if (!fst.isFile()) {
        throw fsError("NotAFile", `${relForMessage(clean)} is not a regular file`, clean);
      }
      if (fst.dev !== resolved.st.dev || fst.ino !== resolved.st.ino) {
        // The file was swapped after resolution; refuse unknown content.
        throw notFound(clean);
      }
      if (maxBytes !== undefined && fst.size > maxBytes) {
        throw fsError(
          "TooLarge",
          `${relForMessage(clean)} exceeds the size limit of ${maxBytes} bytes`,
          clean,
        );
      }
      return {
        handle,
        size: fst.size,
        modifiedMs: fst.mtimeMs,
        etag: etagFor(fst.size, fst.mtimeMs),
        realRel: resolved.realRel,
      };
    } catch (err) {
      await handle.close().catch(() => undefined);
      throw err;
    }
  }

  // -------------------------------------------------------------------------
  // directory creation
  // -------------------------------------------------------------------------

  async createDirectory(rel: string, opts: { parents?: boolean } = {}): Promise<void> {
    const clean = this.validateRel(rel);
    if (this.isDenied(clean)) throw denied(clean);
    if (clean === "") {
      if (opts.parents === true) return; // idempotent: the root exists
      throw fsError("AlreadyExists", "already exists: the root", clean);
    }
    if (opts.parents === true) {
      // Create level by level, verifying inside-root after each step, so
      // symlinked intermediates either resolve inside or abort (fail closed).
      let curAbs = this.root;
      let curRel = "";
      for (const seg of clean.split("/")) {
        const nextRel = curRel === "" ? seg : `${curRel}/${seg}`;
        const nextAbs = path.join(curAbs, seg);
        let st: Stats | undefined;
        try {
          st = await fsp.lstat(nextAbs);
        } catch (err) {
          if (!isErrno(err) || err.code !== "ENOENT") throw toFsError(err, clean);
          st = undefined;
        }
        if (st !== undefined && st.isSymbolicLink()) {
          const real = await this.realpathInRoot(nextAbs, clean);
          const realSt = await fsp.lstat(real).catch((err: unknown) => {
            throw toFsError(err, clean);
          });
          if (!realSt.isDirectory()) {
            throw fsError(
              "NotADirectory",
              `${relForMessage(nextRel)} already exists and is not a directory`,
              clean,
            );
          }
          curAbs = real;
          curRel = this.relOfReal(real);
          if (this.isDenied(curRel)) throw denied(clean);
          continue;
        }
        if (SafeFs.isDirStat(st)) {
          curAbs = await this.realpathInRoot(nextAbs, clean);
          curRel = this.relOfReal(curAbs);
          if (this.isDenied(curRel)) throw denied(clean);
          continue;
        }
        if (st !== undefined) {
          throw fsError(
            "NotADirectory",
            `${relForMessage(nextRel)} already exists and is not a directory`,
            clean,
          );
        }
        try {
          await fsp.mkdir(nextAbs, { mode: 0o750 });
        } catch (err) {
          if (isErrno(err) && err.code === "EEXIST") {
            const again = await fsp.lstat(nextAbs).catch(() => undefined);
            if (SafeFs.isDirStat(again)) {
              curAbs = await this.realpathInRoot(nextAbs, clean);
              curRel = this.relOfReal(curAbs);
              continue;
            }
            if (again === undefined) {
              // Existed and vanished again; retry the next loop round via lstat.
              continue;
            }
            throw fsError(
              "NotADirectory",
              `${relForMessage(nextRel)} already exists and is not a directory`,
              clean,
            );
          }
          throw toFsError(err, clean);
        }
        // Fail closed: the created level must still canonicalise inside root.
        curAbs = await this.realpathInRoot(nextAbs, clean);
        curRel = this.relOfReal(curAbs);
        if (this.isDenied(curRel)) throw denied(clean);
      }
      return;
    }

    // parents=false: parent must exist and be a directory, target must not be.
    const parent = await this.resolveFinal(this.absFor(SafeFs.parentRel(clean)), clean);
    if (this.isDenied(parent.realRel)) throw denied(clean);
    if (!parent.st.isDirectory()) {
      throw fsError("NotFound", `parent directory of ${relForMessage(clean)} not found`, clean);
    }
    const targetAbs = path.join(parent.abs, SafeFs.lastSegment(clean));
    let existing: Stats | undefined;
    try {
      existing = await fsp.lstat(targetAbs);
    } catch (err) {
      if (!isErrno(err) || err.code !== "ENOENT") throw toFsError(err, clean);
    }
    if (existing !== undefined) {
      if (existing.isSymbolicLink()) {
        try {
          await this.realpathInRoot(targetAbs, clean);
        } catch {
          throw notFound(clean); // dangling/outside link: cannot create here
        }
      }
      throw fsError("AlreadyExists", `already exists: ${relForMessage(clean)}`, clean);
    }
    try {
      await fsp.mkdir(targetAbs, { mode: 0o750 });
    } catch (err) {
      if (isErrno(err) && (err.code === "EEXIST" || err.code === "ENOTEMPTY")) {
        throw fsError("AlreadyExists", `already exists: ${relForMessage(clean)}`, clean);
      }
      throw toFsError(err, clean);
    }
    // Fail closed if the location stopped resolving inside the root.
    await this.realpathInRoot(targetAbs, clean);
  }

  // -------------------------------------------------------------------------
  // atomic writes: temp file in target directory + fsync + link/rename
  // -------------------------------------------------------------------------

  /**
   * Open a temp file in the target's directory for an atomic write.
   *  mode "create": target must not exist; commit() = fsync + link() + verify.
   *  mode "replace": target must be an existing regular file; commit() = fsync
   *  + rename(). Preserves the previous file mode when replacing.
   */
  async openWriteStream(rel: string, mode: "create" | "replace"): Promise<WriteTarget> {
    const clean = this.validateRel(rel);
    if (clean === "") {
      throw fsError("InvalidPath", "the root directory cannot be written", clean);
    }
    if (this.isDenied(clean)) throw denied(clean);

    let parentAbs: string;
    let targetAbs: string;
    let targetMode: number;

    if (mode === "create") {
      const parentRel = SafeFs.parentRel(clean);
      let parent: ResolvedPath;
      try {
        parent = await this.resolveFinal(this.absFor(parentRel), clean);
      } catch (err) {
        if (err instanceof FsError && err.kind === "NotFound") {
          throw fsError(
            "NotFound",
            `not found: parent directory of ${relForMessage(clean)}`,
            clean,
          );
        }
        throw err;
      }
      if (this.isDenied(parent.realRel)) throw denied(clean);
      if (!parent.st.isDirectory()) {
        throw fsError("NotFound", `parent directory of ${relForMessage(clean)} not found`, clean);
      }
      const last = SafeFs.lastSegment(clean);
      const resolvedTargetRel = parent.realRel === "" ? last : `${parent.realRel}/${last}`;
      if (this.isDenied(resolvedTargetRel)) throw denied(clean);
      parentAbs = parent.abs;
      targetAbs = path.join(parent.abs, last);
      targetMode = 0o644;
      let existing: Stats | undefined;
      try {
        existing = await fsp.lstat(targetAbs);
      } catch (err) {
        if (!isErrno(err) || err.code !== "ENOENT") throw toFsError(err, clean);
      }
      if (existing !== undefined) {
        if (existing.isSymbolicLink()) {
          try {
            await this.realpathInRoot(targetAbs, clean);
            throw fsError("AlreadyExists", `already exists: ${relForMessage(clean)}`, clean);
          } catch (err) {
            if (err instanceof FsError) throw err;
            throw notFound(clean); // outside/dangling link exists: not found
          }
        }
        throw fsError("AlreadyExists", `already exists: ${relForMessage(clean)}`, clean);
      }
    } else {
      const resolved = await this.resolveFinal(this.absFor(clean), clean);
      if (this.isDenied(resolved.realRel)) throw denied(clean);
      if (!resolved.st.isFile()) {
        throw fsError("NotAFile", `${relForMessage(clean)} is not a regular file`, clean);
      }
      targetAbs = resolved.abs; // canonical location: rename replaces the file, not a link
      targetMode = resolved.st.mode & 0o777;
      parentAbs = path.dirname(resolved.abs);
    }

    const tempAbs = path.join(parentAbs, `${TEMP_PREFIX}${randomBytes(12).toString("hex")}`);
    let handle: FileHandle;
    try {
      handle = await fsp.open(tempAbs, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, targetMode);
    } catch (err) {
      throw toFsError(err, clean);
    }

    let state: "open" | "committed" | "aborted" = "open";
    const cleanupTemp = async (): Promise<void> => {
      await handle.close().catch(() => undefined);
      await fsp.unlink(tempAbs).catch(() => undefined);
    };
    const fsyncDir = async (): Promise<void> => {
      try {
        const dh = await fsp.open(parentAbs, O_RDONLY, 0);
        await dh.sync();
        await dh.close();
      } catch {
        /* best effort */
      }
    };

    return {
      handle,
      rel: clean,
      async commit() {
        if (state === "committed") return;
        if (state === "aborted") {
          // The transfer was abandoned (e.g. client cut the upload): never
          // commit silently - surface the conflict.
          throw fsError(
            "Conflict",
            `upload was aborted before commit: ${relForMessage(clean)}`,
            clean,
          );
        }
        state = "committed";
        try {
          await handle.sync();
        } catch (err) {
          await cleanupTemp();
          throw toFsError(err, clean);
        }
        if (mode === "create") {
          // link() does not dereference; EEXIST means someone created the
          // target first, which keeps creation race-safe.
          try {
            await fsp.link(tempAbs, targetAbs);
          } catch (err) {
            await cleanupTemp();
            if (isErrno(err) && err.code === "EEXIST") {
              throw fsError("AlreadyExists", `already exists: ${relForMessage(clean)}`, clean);
            }
            throw toFsError(err, clean);
          }
          // Post-link sanity: the hardlink must be a regular file resolving
          // inside the root; otherwise undo (fail closed).
          const ok = await (async (): Promise<boolean> => {
            try {
              const st = await fsp.lstat(targetAbs);
              if (!st.isFile()) return false;
              await fsp.realpath(targetAbs);
              return true;
            } catch {
              return false;
            }
          })();
          if (!ok) {
            await fsp.unlink(targetAbs).catch(() => undefined);
            throw fsError("Conflict", `creation conflict: ${relForMessage(clean)}`, clean);
          }
          await cleanupTemp(); // remove the temp entry, keep the linked target
        } else {
          try {
            await fsp.rename(tempAbs, targetAbs);
          } catch (err) {
            await cleanupTemp();
            if (isErrno(err) && (err.code === "EISDIR" || err.code === "ENOTDIR")) {
              throw fsError(
                "Conflict",
                `refused to replace a directory: ${relForMessage(clean)}`,
                clean,
              );
            }
            throw toFsError(err, clean);
          }
        }
        await fsyncDir();
      },
      async abort() {
        if (state === "aborted" || state === "committed") return;
        state = "aborted";
        await cleanupTemp();
      },
    };
  }

  // -------------------------------------------------------------------------
  // delete
  // -------------------------------------------------------------------------

  async deletePath(rel: string, opts: { recursive?: boolean } = {}): Promise<void> {
    const clean = this.validateRel(rel);
    if (clean === "") {
      throw fsError("Conflict", "refused: the root directory cannot be deleted", clean);
    }
    if (this.isDenied(clean)) throw denied(clean);
    const resolved = await this.resolveFinal(this.absFor(clean), clean);
    if (this.isDenied(resolved.realRel)) throw denied(clean);

    if (resolved.st.isFile()) {
      try {
        await fsp.unlink(resolved.abs); // never follows links
      } catch (err) {
        throw toFsError(err, clean);
      }
      return;
    }
    if (!resolved.st.isDirectory()) {
      throw fsError(
        "NotAFile",
        `${relForMessage(clean)} is not a regular file or directory`,
        clean,
      );
    }

    if (opts.recursive !== true) {
      try {
        await fsp.rmdir(resolved.abs);
      } catch (err) {
        if (isErrno(err) && err.code === "ENOTEMPTY") {
          throw fsError(
            "NotEmpty",
            `${relForMessage(clean)} is not empty; pass recursive: true`,
            clean,
          );
        }
        throw toFsError(err, clean);
      }
      return;
    }

    // Pre-scan the whole subtree BEFORE deleting anything: any denied path
    // fails the entire operation (no partial deletes).
    let visited = 0;
    const prescan = async (dirAbs: string, dirRel: string, depth: number): Promise<void> => {
      if (depth > MAX_WALK_DEPTH) {
        throw fsError(
          "TooLarge",
          `${relForMessage(clean)} exceeds the maximum supported depth`,
          clean,
        );
      }
      let dirents: import("node:fs").Dirent[];
      try {
        dirents = await fsp.readdir(dirAbs, { withFileTypes: true });
      } catch (err) {
        throw toFsError(err, dirRel);
      }
      for (const dirent of dirents) {
        visited += 1;
        if (visited > MAX_WALK_ENTRIES) {
          throw fsError(
            "TooLarge",
            `${relForMessage(clean)} exceeds the ${MAX_WALK_ENTRIES}-entry limit for recursive operations`,
            clean,
          );
        }
        const childRel = dirRel === "" ? dirent.name : `${dirRel}/${dirent.name}`;
        if (this.isDenied(childRel)) throw denied(childRel);
        const childAbs = path.join(dirAbs, dirent.name);
        let st: Stats;
        try {
          st = await fsp.lstat(childAbs);
        } catch (err) {
          if (isErrno(err) && err.code === "ENOENT") continue;
          throw toFsError(err, clean);
        }
        if (st.isSymbolicLink()) {
          // The link itself will be unlinked; only check its resolved rel if
          // it lands inside the root.
          try {
            const real = await fsp.realpath(childAbs);
            if (real === this.root || real.startsWith(this.root + path.sep)) {
              if (this.isDenied(this.relOfReal(real))) throw denied(childRel);
            }
          } catch {
            /* dangling or outside: the link inode is removed either way */
          }
          continue;
        }
        if (st.isDirectory()) {
          await prescan(childAbs, childRel, depth + 1);
        }
      }
    };
    await prescan(resolved.abs, resolved.realRel, 0);
    await this.unlinkTree(resolved.abs, 0, clean);
  }

  /** Post-order removal of a prescanned tree. Never follows symlinks. */
  private async unlinkTree(dirAbs: string, depth: number, userRel: string): Promise<void> {
    if (depth > MAX_WALK_DEPTH) {
      throw fsError(
        "TooLarge",
        `${relForMessage(userRel)} exceeds the maximum supported depth`,
        userRel,
      );
    }
    let dirents: import("node:fs").Dirent[];
    try {
      dirents = await fsp.readdir(dirAbs, { withFileTypes: true });
    } catch (err) {
      throw toFsError(err, userRel);
    }
    for (const dirent of dirents) {
      const childAbs = path.join(dirAbs, dirent.name);
      let st: Stats;
      try {
        st = await fsp.lstat(childAbs);
      } catch (err) {
        if (isErrno(err) && err.code === "ENOENT") continue;
        throw toFsError(err, userRel);
      }
      if (st.isSymbolicLink() || st.isFile()) {
        try {
          await fsp.unlink(childAbs); // never follows links
        } catch (err) {
          if (!isErrno(err) || err.code !== "ENOENT") throw toFsError(err, userRel);
        }
        continue;
      }
      if (st.isDirectory()) {
        try {
          await this.unlinkTree(childAbs, depth + 1, userRel);
        } catch (err) {
          throw toFsError(err, userRel);
        }
      }
    }
    try {
      await fsp.rmdir(dirAbs);
    } catch (err) {
      if (!isErrno(err) || err.code !== "ENOENT") throw toFsError(err, userRel);
    }
  }

  // -------------------------------------------------------------------------
  // move
  // ---------------------------------------------------------------------------

  async move(from: string, to: string, opts: { overwrite?: boolean } = {}): Promise<void> {
    const fromClean = this.validateRel(from);
    const toClean = this.validateRel(to);
    const deniedFrom = this.isDenied(fromClean);
    const deniedTo = this.isDenied(toClean);
    if (deniedFrom || deniedTo) throw denied(deniedFrom ? fromClean : toClean);
    if (fromClean === "") {
      throw fsError("Conflict", "refused: the root directory cannot be moved", fromClean);
    }
    const src = await this.resolveFinal(this.absFor(fromClean), fromClean);
    if (this.isDenied(src.realRel)) throw denied(fromClean);
    const dest = await this.resolveForWrite(toClean);

    if (src.st.isDirectory()) {
      if (dest.targetAbs === src.abs || dest.targetAbs.startsWith(src.abs + path.sep)) {
        throw fsError(
          "Conflict",
          `refused: cannot move ${relForMessage(fromClean)} into itself`,
          fromClean,
        );
      }
    }
    await this.checkDestinationForMove(dest.targetAbs, toClean, opts.overwrite === true);
    try {
      await fsp.rename(src.abs, dest.targetAbs);
    } catch (err) {
      throw toFsError(err, toClean);
    }
  }

  // rename() onto an existing directory would replace/merge silently, so the
  // destination type is re-checked right before the rename.
  private async checkDestinationForMove(
    targetAbs: string,
    clean: string,
    overwrite: boolean,
  ): Promise<void> {
    let existing: Stats | undefined;
    try {
      existing = await fsp.lstat(targetAbs);
    } catch (err) {
      if (isErrno(err) && err.code === "ENOENT") return;
      throw toFsError(err, clean);
    }
    if (existing.isSymbolicLink()) {
      const real = await this.realpathInRoot(targetAbs, clean).catch(() => null);
      if (real === null) throw notFound(clean); // outside/dangling link
      const realSt = await fsp.lstat(real).catch((err: unknown) => {
        throw toFsError(err, clean);
      });
      if (realSt.isDirectory()) {
        throw fsError(
          "Conflict",
          `refused to overwrite the directory ${relForMessage(clean)}`,
          clean,
        );
      }
      existing = realSt;
    }
    if (existing.isDirectory()) {
      throw fsError(
        "Conflict",
        `refused to overwrite the directory ${relForMessage(clean)}`,
        clean,
      );
    }
    if (!overwrite) {
      throw fsError("AlreadyExists", `already exists: ${relForMessage(clean)}`, clean);
    }
  }

  // -------------------------------------------------------------------------
  // copy
  // ---------------------------------------------------------------------------

  async copy(
    from: string,
    to: string,
    opts: { overwrite?: boolean; recursive?: boolean; maxTotalBytes: number },
  ): Promise<void> {
    const fromClean = this.validateRel(from);
    const toClean = this.validateRel(to);
    const deniedFrom = this.isDenied(fromClean);
    const deniedTo = this.isDenied(toClean);
    if (deniedFrom || deniedTo) throw denied(deniedFrom ? fromClean : toClean);
    if (fromClean === "") {
      throw fsError("Conflict", "refused: the root directory cannot be copied", fromClean);
    }
    const src = await this.resolveFinal(this.absFor(fromClean), fromClean);
    if (this.isDenied(src.realRel)) throw denied(fromClean);
    const dest = await this.resolveForWrite(toClean);

    if (src.st.isDirectory()) {
      if (dest.targetAbs === src.abs || dest.targetAbs.startsWith(src.abs + path.sep)) {
        throw fsError(
          "Conflict",
          `refused: cannot copy ${relForMessage(fromClean)} into itself`,
          fromClean,
        );
      }
      await this.copyDirectory(src.abs, fromClean, dest.targetAbs, toClean, toClean, opts);
      return;
    }
    if (!src.st.isFile()) {
      throw fsError(
        "NotAFile",
        `${relForMessage(fromClean)} is not a regular file or directory`,
        fromClean,
      );
    }
    await this.checkDestinationForCopy(dest.targetAbs, toClean, opts.overwrite === true);
    await this.copyFileTo(
      src.abs,
      src.st,
      fromClean,
      dest.targetAbs,
      toClean,
      opts.maxTotalBytes,
      opts.overwrite === true,
    );
  }

  private async checkDestinationForCopy(
    targetAbs: string,
    clean: string,
    overwrite: boolean,
  ): Promise<void> {
    let existing: Stats | undefined;
    try {
      existing = await fsp.lstat(targetAbs);
    } catch (err) {
      if (isErrno(err) && err.code === "ENOENT") return;
      throw toFsError(err, clean);
    }
    if (existing.isSymbolicLink()) {
      const real = await this.realpathInRoot(targetAbs, clean).catch(() => null);
      if (real === null) throw notFound(clean);
      const realSt = await fsp.lstat(real).catch((err: unknown) => {
        throw toFsError(err, clean);
      });
      existing = realSt;
    }
    if (existing.isDirectory()) {
      throw fsError(
        "Conflict",
        `refused to overwrite the directory ${relForMessage(clean)}`,
        clean,
      );
    }
    if (!overwrite) {
      throw fsError("AlreadyExists", `already exists: ${relForMessage(clean)}`, clean);
    }
  }

  /** Single-file copy: stream bytes temp->fsync, then link (create) or rename (replace). */
  private async copyFileTo(
    srcAbs: string,
    srcSt: Stats,
    srcRel: string,
    dstAbs: string,
    dstRel: string,
    maxTotalBytes: number,
    overwrite: boolean,
  ): Promise<void> {
    const srcHandle = await fsp.open(srcAbs, O_RDONLY | O_NOFOLLOW, 0).catch((err: unknown) => {
      throw toFsError(err, srcRel);
    });
    let tempAbs: string | undefined;
    let tempHandle: FileHandle | undefined;
    try {
      const fst = await srcHandle.stat().catch((err: unknown) => {
        throw toFsError(err, srcRel);
      });
      if (!fst.isFile() || fst.dev !== srcSt.dev || fst.ino !== srcSt.ino) {
        throw notFound(srcRel);
      }
      const parentDir = path.dirname(dstAbs);
      tempAbs = path.join(parentDir, `${TEMP_PREFIX}${randomBytes(12).toString("hex")}`);
      tempHandle = await fsp
        .open(tempAbs, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, fst.mode & 0o777)
        .catch((err: unknown) => {
          throw toFsError(err, dstRel);
        });
      const chunkSize = Math.min(1024 * 1024, Math.max(1, fst.size));
      const buf = Buffer.alloc(chunkSize);
      let written = 0;
      for (;;) {
        const { bytesRead } = await srcHandle.read(buf, 0, buf.length, written);
        if (bytesRead === 0) break;
        written += bytesRead;
        if (written > maxTotalBytes) {
          throw fsError(
            "TooLarge",
            `copy exceeds the total size cap of ${maxTotalBytes} bytes`,
            srcRel,
          );
        }
        await tempHandle.write(buf, 0, bytesRead);
      }
      await tempHandle.sync();
      await tempHandle.close();
      tempHandle = undefined;
      if (overwrite) {
        try {
          await fsp.rename(tempAbs, dstAbs);
        } catch (err) {
          if (isErrno(err) && (err.code === "EISDIR" || err.code === "ENOTDIR")) {
            throw fsError(
              "Conflict",
              `refused to overwrite a directory: ${relForMessage(dstRel)}`,
              dstRel,
            );
          }
          throw toFsError(err, dstRel);
        }
      } else {
        try {
          await fsp.link(tempAbs, dstAbs);
        } catch (err) {
          if (isErrno(err) && err.code === "EEXIST") {
            throw fsError("AlreadyExists", `already exists: ${relForMessage(dstRel)}`, dstRel);
          }
          throw toFsError(err, dstRel);
        }
      }
      await fsp.unlink(tempAbs).catch(() => undefined);
      tempAbs = undefined;
    } catch (err) {
      if (tempHandle !== undefined) await tempHandle.close().catch(() => undefined);
      if (tempAbs !== undefined) await fsp.unlink(tempAbs).catch(() => undefined);
      throw err;
    } finally {
      await srcHandle.close().catch(() => undefined);
    }
  }

  /**
   * Recursive directory copy. Symlinks are copied as links, and only when they
   * resolve inside the root; links that resolve outside are skipped. Budget
   * and denials are validated in a pre-scan before anything is written; a
   * failure mid-copy best-effort removes the partially created destination.
   */
  private async copyDirectory(
    srcAbsRoot: string,
    srcRelRoot: string,
    dstAbsRoot: string,
    srcRelForMessages: string,
    dstRel: string,
    opts: { overwrite?: boolean; recursive?: boolean; maxTotalBytes: number },
  ): Promise<void> {
    if (opts.recursive !== true) {
      throw fsError(
        "InvalidPath",
        `${relForMessage(srcRelForMessages)} is a directory; pass recursive: true to copy it`,
        srcRelForMessages,
      );
    }
    // The destination directory must not exist at all (more restrictive than
    // move-overwrite): no merging.
    let exists: Stats | undefined;
    try {
      exists = await fsp.lstat(dstAbsRoot);
    } catch (err) {
      if (!isErrno(err) || err.code !== "ENOENT") throw toFsError(err, dstRel);
    }
    if (exists !== undefined) {
      throw fsError("AlreadyExists", `already exists: ${relForMessage(dstRel)}`, dstRel);
    }

    type CopyOp =
      | { op: "mkdir"; abs: string; mode: number }
      | { op: "file"; srcAbs: string; st: Stats; srcRel: string; dstAbs: string }
      | { op: "link"; dstAbs: string; target: string };

    const ops: CopyOp[] = [];
    let budget = opts.maxTotalBytes;
    let visited = 0;

    interface ScanItem {
      srcAbs: string;
      srcRel: string;
      dstAbs: string;
      depth: number;
    }
    const queue: ScanItem[] = [
      { srcAbs: srcAbsRoot, srcRel: srcRelRoot, dstAbs: dstAbsRoot, depth: 0 },
    ];

    for (let idx = 0; idx < queue.length; idx++) {
      const item = queue[idx];
      if (item === undefined) continue;
      if (item.depth > MAX_WALK_DEPTH) {
        throw fsError(
          "TooLarge",
          `${relForMessage(srcRelForMessages)} exceeds the maximum supported depth`,
          srcRelForMessages,
        );
      }
      let dirents: import("node:fs").Dirent[];
      try {
        dirents = await fsp.readdir(item.srcAbs, { withFileTypes: true });
      } catch (err) {
        throw toFsError(err, item.srcRel);
      }
      for (const dirent of dirents) {
        visited += 1;
        if (visited > MAX_WALK_ENTRIES) {
          throw fsError(
            "TooLarge",
            `copy exceeds the ${MAX_WALK_ENTRIES}-entry limit`,
            srcRelForMessages,
          );
        }
        const childRel = `${item.srcRel}/${dirent.name}`;
        if (this.isDenied(childRel)) throw denied(childRel);
        const childAbs = path.join(item.srcAbs, dirent.name);
        const childDst = path.join(item.dstAbs, dirent.name);
        let st: Stats;
        try {
          st = await fsp.lstat(childAbs);
        } catch (err) {
          if (isErrno(err) && err.code === "ENOENT") continue;
          throw toFsError(err, childRel);
        }
        if (st.isSymbolicLink()) {
          let linkTarget: string;
          try {
            linkTarget = await fsp.readlink(childAbs);
          } catch {
            continue;
          }
          try {
            const real = await fsp.realpath(childAbs);
            if (real !== this.root && !real.startsWith(this.root + path.sep)) {
              continue; // links outside the root are skipped
            }
            if (this.isDenied(this.relOfReal(real))) throw denied(childRel);
          } catch {
            continue; // dangling: resolves nowhere, skip
          }
          ops.push({ op: "link", dstAbs: childDst, target: linkTarget });
          continue;
        }
        if (st.isDirectory()) {
          if (item.depth + 1 > MAX_WALK_DEPTH) {
            throw fsError(
              "TooLarge",
              `${relForMessage(srcRelForMessages)} exceeds the maximum supported depth`,
              srcRelForMessages,
            );
          }
          ops.push({ op: "mkdir", abs: childDst, mode: st.mode & 0o777 });
          queue.push({
            srcAbs: childAbs,
            srcRel: childRel,
            dstAbs: childDst,
            depth: item.depth + 1,
          });
          continue;
        }
        if (st.isFile()) {
          if (st.size > budget) {
            throw fsError(
              "TooLarge",
              `copy exceeds the total size cap of ${opts.maxTotalBytes} bytes`,
              srcRelForMessages,
            );
          }
          budget -= st.size;
          ops.push({
            op: "file",
            srcAbs: childAbs,
            st,
            srcRel: childRel,
            dstAbs: childDst,
          });
        }
      }
    }

    ops.unshift({ op: "mkdir", abs: dstAbsRoot, mode: 0o755 });
    try {
      for (const op of ops) {
        if (op.op === "mkdir") {
          try {
            await fsp.mkdir(op.abs, { mode: op.mode });
          } catch (err) {
            throw toFsError(err, dstRel);
          }
        } else if (op.op === "link") {
          try {
            await fsp.symlink(op.target, op.dstAbs);
          } catch (err) {
            if (isErrno(err) && err.code === "ENOENT") continue; // parent vanished
            throw toFsError(err, dstRel);
          }
        } else {
          await this.copyFileTo(
            op.srcAbs,
            op.st,
            op.srcRel,
            op.dstAbs,
            dstRel,
            opts.maxTotalBytes,
            false,
          );
        }
      }
    } catch (err) {
      // Best-effort rollback of the partially created destination tree.
      await fsp.rm(dstAbsRoot, { recursive: true, force: true }).catch(() => undefined);
      throw err;
    }
  }

  // -------------------------------------------------------------------------
  // shared internal helpers
  // -------------------------------------------------------------------------

  /**
   * Resolve a write destination: realpath the parent, verify inside the root,
   * append the validated final segment; denied parents/targets refuse.
   */
  private async resolveForWrite(clean: string): Promise<{
    parentAbs: string;
    targetAbs: string;
  }> {
    if (clean === "") {
      throw fsError("AlreadyExists", "already exists: the root", clean);
    }
    const parentRel = SafeFs.parentRel(clean);
    const parent = await this.resolveFinal(this.absFor(parentRel), clean);
    if (this.isDenied(parent.realRel)) throw denied(clean);
    if (!parent.st.isDirectory()) {
      throw fsError("NotFound", `parent directory of ${relForMessage(clean)} not found`, clean);
    }
    const last = SafeFs.lastSegment(clean);
    const resolvedTargetRel = parent.realRel === "" ? last : `${parent.realRel}/${last}`;
    if (this.isDenied(resolvedTargetRel)) throw denied(clean);
    return { parentAbs: parent.abs, targetAbs: path.join(parent.abs, last) };
  }
}
