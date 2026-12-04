import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { PATH_DESCRIPTION, requirePermission, textResult, toolCallback } from "./shared.js";
import type { ToolContext } from "./shared.js";

export function registerMove(server: McpServer, ctx: ToolContext): void {
  const shape = {
    from: z.string().describe(`Source path. ${PATH_DESCRIPTION}`),
    to: z.string().describe(`${PATH_DESCRIPTION} Destination; its parent directory must exist.`),
    overwrite: z
      .boolean()
      .optional()
      .describe(
        "Replace an existing regular FILE at the destination. Existing directories are never " +
          "overwritten. Default false (destination must not exist). Requires the 'update' " +
          "permission when the destination exists.",
      ),
  };
  server.registerTool(
    "move",
    {
      title: "Move (rename) file or directory",
      description:
        "Move (rename) a file or directory within this token's root using an atomic rename. " +
        "Directories cannot be moved into themselves. Requires 'delete' and 'create' " +
        "permissions, plus 'update' when overwrite would replace an existing destination file.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "move", {
      pathOf: (args) =>
        `${ctx.safeFs.validateRel(args.from ?? "")} -> ${ctx.safeFs.validateRel(args.to ?? "")}`,
      run: async (args) => {
        requirePermission(ctx, "delete");
        requirePermission(ctx, "create");
        const from = ctx.safeFs.validateRel(args.from ?? "");
        const to = ctx.safeFs.validateRel(args.to ?? "");
        if (args.overwrite === true) {
          // Metadata-only lookup to decide whether 'update' is required.
          const destStat = await ctx.safeFs.statEntry(to);
          if (destStat !== null) requirePermission(ctx, "update");
        }
        await ctx.safeFs.move(from, to, { overwrite: args.overwrite === true });
        return textResult({ from, to, moved: true });
      },
    }),
  );
}
