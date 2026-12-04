import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { PATH_DESCRIPTION, requirePermission, textResult, toolCallback } from "./shared.js";
import type { ToolContext } from "./shared.js";

export function registerCreateDirectory(server: McpServer, ctx: ToolContext): void {
  const shape = {
    path: z.string().describe(`${PATH_DESCRIPTION} The directory to create.`),
    parents: z
      .boolean()
      .optional()
      .describe(
        "Create missing parent directories one level at a time. Default false: the immediate " +
          "parent must already exist. With parents=true the call is idempotent when the path " +
          "already is a directory.",
      ),
  };
  server.registerTool(
    "create_directory",
    {
      title: "Create directory",
      description:
        "Create a directory inside this token's root. Without parents=true the immediate parent " +
        "directory must already exist and the target must not exist. Symlinks in the parent chain " +
        "are only followed while they stay inside the root. Requires the 'create' permission.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "create_directory", {
      pathOf: (args) => ctx.safeFs.validateRel(args.path ?? ""),
      run: async (args) => {
        requirePermission(ctx, "create");
        const rel = ctx.safeFs.validateRel(args.path ?? "");
        const parents = args.parents === true;
        await ctx.safeFs.createDirectory(rel, { parents });
        return textResult({ path: rel, created: true, parents });
      },
    }),
  );
}
