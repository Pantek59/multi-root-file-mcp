import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  COPY_TOTAL_CAP_MULTIPLIER,
  PATH_DESCRIPTION,
  requirePermission,
  textResult,
  toolCallback,
} from "./shared.js";
import type { ToolContext } from "./shared.js";

export function registerCopy(server: McpServer, ctx: ToolContext): void {
  const shape = {
    from: z.string().describe(`Source path. ${PATH_DESCRIPTION}`),
    to: z
      .string()
      .describe(
        `${PATH_DESCRIPTION} Destination; its parent directory must exist and must not exist itself.`,
      ),
    overwrite: z
      .boolean()
      .optional()
      .describe(
        "Replace an existing regular FILE at the destination. Directories are never overwritten " +
          "(and an existing destination directory is always an error for directory copies). " +
          "Default false. Requires the 'update' permission when the destination exists.",
      ),
    recursive: z
      .boolean()
      .optional()
      .describe(
        "Required to copy a directory (copies contents recursively). Symlinks are copied as " +
          "links and only when they resolve inside the root; links pointing outside are skipped. " +
          `The entire copy is capped at ${COPY_TOTAL_CAP_MULTIPLIER}x the HTTP file size limit ` +
          "(COPY_TOTAL_BYTES_CAP). Default false.",
      ),
  };
  server.registerTool(
    "copy",
    {
      title: "Copy file or directory",
      description:
        "Copy a file, or a directory (recursively=true) within this token's root. Requires the " +
        "'read' permission on the source, 'create' on the destination, plus 'update' when " +
        "overwrite would replace an existing destination file.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "copy", {
      pathOf: (args) =>
        `${ctx.safeFs.validateRel(args.from ?? "")} -> ${ctx.safeFs.validateRel(args.to ?? "")}`,
      run: async (args) => {
        requirePermission(ctx, "read");
        requirePermission(ctx, "create");
        const from = ctx.safeFs.validateRel(args.from ?? "");
        const to = ctx.safeFs.validateRel(args.to ?? "");
        if (args.overwrite === true) {
          const destStat = await ctx.safeFs.statEntry(to);
          if (destStat !== null) requirePermission(ctx, "update");
        }
        await ctx.safeFs.copy(from, to, {
          overwrite: args.overwrite === true,
          recursive: args.recursive === true,
          maxTotalBytes: ctx.limits.copyTotalCap,
        });
        return textResult({ from, to, copied: true });
      },
    }),
  );
}
