import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { PATH_DESCRIPTION, requirePermission, textResult, toolCallback } from "./shared.js";
import type { ToolContext } from "./shared.js";

export function registerListDirectory(server: McpServer, ctx: ToolContext): void {
  const shape = {
    path: z.string().describe(`${PATH_DESCRIPTION} Omit for the root; defaults to the root.`),
    recursive: z
      .boolean()
      .optional()
      .describe(
        "Also list the contents of subdirectories (breadth-first, capped depth; listed " +
          "symlinked directories are not descended into). Default false.",
      ),
    maxEntries: z
      .number()
      .int()
      .min(1)
      .max(5000)
      .optional()
      .describe(
        "Maximum number of entries to return; if more exist, truncated=true is set. Default 1000.",
      ),
  };
  server.registerTool(
    "list_directory",
    {
      title: "List directory",
      description:
        "List the contents of a directory inside this token's root folder. Returns entries with " +
        "name, path (root-relative), type (file|directory), size in bytes and last modification " +
        "time in epoch milliseconds. Denied or outside-the-root paths are invisible. " +
        "Requires the 'read' permission.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "list_directory", {
      pathOf: (args) => ctx.safeFs.validateRel(args.path ?? ""),
      run: async (args) => {
        requirePermission(ctx, "read");
        const rel = ctx.safeFs.validateRel(args.path ?? "");
        const out = await ctx.safeFs.listDirectory(rel, {
          recursive: args.recursive === true,
          maxEntries: args.maxEntries ?? 1000,
        });
        return textResult(out);
      },
    }),
  );
}
