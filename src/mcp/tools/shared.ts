/**
 * Shared plumbing for MCP tools: permission checks, result shaping, audit
 * wrapping and the single place where typed errors become MCP error text
 * (brief sections 5 and 8).
 */
import { z } from "zod";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { RequestHandlerExtra } from "@modelcontextprotocol/sdk/shared/protocol.js";
import type { ServerRequest, ServerNotification } from "@modelcontextprotocol/sdk/types.js";
import type { ShapeOutput } from "@modelcontextprotocol/sdk/server/zod-compat.js";
import { FsError, fsError } from "../../errors.js";
import type { Permission } from "../../config.js";
import type { AuditLogger } from "../../audit.js";
import type { SafeFs } from "../../safeFs.js";

type ToolExtra = RequestHandlerExtra<ServerRequest, ServerNotification>;

/** The brief fixes the copy cap at httpMaxFileBytes x 10 (safety limit). */
export const COPY_TOTAL_CAP_MULTIPLIER = 10;

export interface ToolContext {
  safeFs: SafeFs;
  /** Root name and permissions (from authentication). */
  rootName: string;
  permissions: ReadonlySet<Permission>;
  limits: {
    mcpMaxFileBytes: number;
    httpMaxFileBytes: number;
    copyTotalCap: number;
  };
  publicBaseUrl: string;
  audit: AuditLogger;
  ip: string;
}

export function requirePermission(ctx: ToolContext, permission: Permission): void {
  if (!ctx.permissions.has(permission)) {
    throw fsError(
      "PermissionDenied",
      `permission denied: this token does not grant the "${permission}" permission`,
    );
  }
}

export function textResult(payload: unknown): CallToolResult {
  return {
    content: [{ type: "text", text: JSON.stringify(payload) }],
  };
}

export function errorResult(message: string): CallToolResult {
  return {
    content: [{ type: "text", text: message }],
    isError: true,
  };
}

/**
 * Map a typed error to a short, actionable MCP message. Messages never contain
 * absolute server paths - safeFs guarantees root-relative paths only.
 */
export function mcpErrorMessage(err: unknown): string {
  if (err instanceof FsError) {
    return err.message;
  }
  return "internal error";
}

/** TooLarge errors gain a pointer to the /files endpoint (brief section 5). */
export function filesEndpointHint(err: unknown, ctx: ToolContext, method: "GET" | "PUT"): string {
  const base = mcpErrorMessage(err);
  if (err instanceof FsError && err.kind === "TooLarge") {
    const rel = err.relPath ?? "";
    return `${base}\nHint: use the /files endpoint for this file: ${method} ${ctx.publicBaseUrl}/files/${rel} (Authorization: Bearer <token>)`;
  }
  return base;
}

interface ToolHooks<Args> {
  /** Root-relative path for the audit log (e.g. "from -> to" for move/copy). */
  pathOf(args: Args): string;
  bytesOf?(args: Args): number | undefined;
  run(args: Args): Promise<CallToolResult>;
}

export type ToolArgsShape = z.ZodRawShape;

interface ToolHooks<Args> {
  /** Root-relative path for the audit log (e.g. "from -> to" for move/copy). */
  pathOf(args: Args): string;
  bytesOf?(args: Args): number | undefined;
  run(args: Args): Promise<CallToolResult>;
}

/**
 * Build the registerTool callback: logs one audit event per call and converts
 * thrown errors into isError results. Unexpected (non-typed) errors become a
 * generic "internal error" - details go to the logs only. The shape is passed
 * explicitly so its parsed output type matches the SDK's ShapeOutput<Shape>.
 */
export function toolCallback<Shape extends ToolArgsShape>(
  shape: Shape,
  ctx: ToolContext,
  op: string,
  hooks: ToolHooks<ShapeOutput<Shape>>,
): (args: ShapeOutput<Shape>, extra: ToolExtra) => Promise<CallToolResult> {
  return async (args: ShapeOutput<Shape>, _extra: ToolExtra): Promise<CallToolResult> => {
    const relPath = hooks.pathOf(args);
    const audit = (status: string, bytes?: number): void => {
      try {
        ctx.audit.audit({
          root: ctx.rootName,
          surface: "mcp",
          op,
          path: relPath,
          status,
          ...(bytes !== undefined ? { bytes } : {}),
          ip: ctx.ip,
        });
      } catch {
        /* audit failures must not break the tool result */
      }
    };
    try {
      const result = await hooks.run(args);
      audit(result.isError === true ? "error" : "ok", hooks.bytesOf?.(args));
      return result;
    } catch (err) {
      if (!(err instanceof FsError)) {
        ctx.audit.logger.error({
          kind: "toolError",
          op,
          root: ctx.rootName,
          msg: err instanceof Error ? err.message : String(err),
        });
      }
      audit("error");
      return errorResult(
        err instanceof FsError && err.kind === "TooLarge"
          ? filesEndpointHint(err, ctx, "PUT")
          : mcpErrorMessage(err),
      );
    }
  };
}

export const PATH_DESCRIPTION =
  "Root-relative POSIX path, e.g. 'docs/readme.md'. '' or '.' means the root of " +
  "this token's folder. A leading '/' is trimmed. '..' segments, backslashes and " +
  "NUL bytes are rejected. Maximum 1024 characters, 255 per segment.";
