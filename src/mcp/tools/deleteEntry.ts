import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { PATH_DESCRIPTION, requirePermission, textResult, toolCallback } from "./shared.js";
import type { ToolContext } from "./shared.js";

export function registerDelete(server: McpServer, ctx: ToolContext): void {
  const shape = {
    path: z.string().describe(`${PATH_DESCRIPTION} Deleting the root itself is always refused.`),
    recursive: z
      .boolean()
      .optional()
      .describe(
        "Directories: delete with all contents (files and symlinks inside are removed; symlinks " +
          "are never followed). Default false: non-empty directories fail. If any denied path " +
          "would be removed, the whole operation fails upfront.",
      ),
  };
  server.registerTool(
    "delete",
    {
      title: "Delete file or directory",
      description:
        "Hard-delete a file, or a directory (recursively only when recursive=true is passed). " +
        "Non-recursive directory deletes fail when the directory is not empty. The root itself " +
        "cannot be deleted. Deletion is permanent; there is no trash or undo. Requires the " +
        "'delete' permission.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "delete", {
      pathOf: (args) => ctx.safeFs.validateRel(args.path ?? ""),
      run: async (args) => {
        requirePermission(ctx, "delete");
        const rel = ctx.safeFs.validateRel(args.path ?? "");
        const recursive = args.recursive === true;
        await ctx.safeFs.deletePath(rel, { recursive });
        return textResult({ path: rel, deleted: true, recursive });
      },
    }),
  );
}
