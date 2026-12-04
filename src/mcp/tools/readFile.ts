import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  PATH_DESCRIPTION,
  errorResult,
  filesEndpointHint,
  requirePermission,
  textResult,
  toolCallback,
} from "./shared.js";
import type { ToolContext } from "./shared.js";

export function registerReadFile(server: McpServer, ctx: ToolContext): void {
  const shape = {
    path: z.string().describe(`${PATH_DESCRIPTION} The file must be small enough:`),
    encoding: z
      .enum(["utf8", "base64"])
      .optional()
      .describe(
        "Content encoding of the returned string. Default 'utf8' (rejects files that are not " +
          "valid UTF-8 - read those with 'base64' instead).",
      ),
  };
  server.registerTool(
    "read_file",
    {
      title: "Read file",
      description:
        "Read a regular file inside this token's root and return its text content. Files up to " +
        "the configured MCP limit (1 MB by default) are supported; for larger files use the " +
        "HTTP endpoint instead (the error names it). Binary files should be read with " +
        "encoding 'base64'. Requires the 'read' permission.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "read_file", {
      pathOf: (args) => ctx.safeFs.validateRel(args.path ?? ""),
      run: async (args) => {
        requirePermission(ctx, "read");
        const rel = ctx.safeFs.validateRel(args.path ?? "");
        try {
          const out = await ctx.safeFs.readFile(rel, {
            encoding: args.encoding ?? "utf8",
            maxBytes: ctx.limits.mcpMaxFileBytes,
          });
          return textResult(out);
        } catch (err) {
          return errorResult(filesEndpointHint(err, ctx, "GET"));
        }
      },
    }),
  );
}
