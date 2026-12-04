/**
 * Typed filesystem/permission errors.
 *
 * The brief (section 8) defines the exact set of error kinds; safeFs throws
 * these and a single mapping turns them into MCP error text and HTTP status
 * codes. Messages must only ever contain root-relative paths.
 */
export type FsErrorKind =
  | "NotFound"
  | "AlreadyExists"
  | "PermissionDenied"
  | "Conflict"
  | "TooLarge"
  | "InvalidPath"
  | "NotAFile"
  | "NotADirectory"
  | "NotEmpty";

export class FsError extends Error {
  readonly kind: FsErrorKind;
  /** Root-relative path involved, if any. Never an absolute server path. */
  readonly relPath?: string;

  constructor(kind: FsErrorKind, message: string, relPath?: string) {
    super(message);
    this.name = "FsError";
    this.kind = kind;
    if (relPath !== undefined) this.relPath = relPath;
  }

  get notFound(): boolean {
    return this.kind === "NotFound";
  }
}

export function fsError(kind: FsErrorKind, message: string, relPath?: string): FsError {
  return new FsError(kind, message, relPath);
}

export function isFsError(err: unknown): err is FsError {
  return err instanceof FsError;
}

/** Default HTTP status per kind. Special endpoints may override (e.g. 412/413/409). */
export function httpStatusFor(err: unknown): number {
  if (isFsError(err)) {
    switch (err.kind) {
      case "NotFound":
        return 404;
      case "AlreadyExists":
        return 409;
      case "PermissionDenied":
        return 403;
      case "Conflict":
        return 409;
      case "TooLarge":
        return 413;
      case "InvalidPath":
        return 400;
      case "NotAFile":
        return 400;
      case "NotADirectory":
        return 400;
      case "NotEmpty":
        return 409;
    }
  }
  return 500;
}

/** Short root-relative display for messages; the root itself is "the root". */
export function relForMessage(rel: string): string {
  return rel === "" ? "the root" : rel;
}
