import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { fsError, relForMessage } from "../../errors.js";
import { PATH_DESCRIPTION, requirePermission, textResult, toolCallback } from "./shared.js";
import type { ToolContext } from "./shared.js";
import { mimeTypeFor } from "../../mime.js";

export function registerStat(server: McpServer, ctx: ToolContext): void {
  const shape = {
    path: z.string().describe(`${PATH_DESCRIPTION} Omit ('' or '.') to stat the root.`),
  };
  server.registerTool(
    "stat",
    {
      title: "Stat path",
      description:
        "Return metadata for a file or directory inside this token's root: type, size in bytes, " +
        "last modification time (epoch ms), and for files the etag (weak identifier " +
        '"<size>-<mtimeMs>", used for conditional updates) and the MIME type. ' +
        "Requires the 'read' permission.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "stat", {
      pathOf: (args) => ctx.safeFs.validateRel(args.path ?? ""),
      run: async (args) => {
        requirePermission(ctx, "read");
        const rel = ctx.safeFs.validateRel(args.path ?? "");
        const info = await ctx.safeFs.statEntry(rel);
        if (info === null) {
          throw fsError("NotFound", `not found: ${relForMessage(rel)}`, rel);
        }
        if (info.type === "file") {
          return textResult({
            type: "file",
            size: info.size,
            modifiedMs: info.modifiedMs,
            etag: info.etag,
            mimeType: mimeTypeFor(rel),
          });
        }
        return textResult({ type: "directory", size: 0, modifiedMs: info.modifiedMs });
      },
    }),
  );
}
