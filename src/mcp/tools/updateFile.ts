import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { fsError, relForMessage } from "../../errors.js";
import { etagMatches, formatEtag } from "../../etag.js";
import { PATH_DESCRIPTION, requirePermission, textResult, toolCallback } from "./shared.js";
import type { ToolContext } from "./shared.js";
import { decodeContent } from "./createFile.js";

export function registerUpdateFile(server: McpServer, ctx: ToolContext): void {
  const shape = {
    path: z.string().describe(`${PATH_DESCRIPTION} The file must be an existing regular file.`),
    content: z
      .string()
      .describe("New file content (see encoding). The previous content is discarded."),
    encoding: z
      .enum(["utf8", "base64"])
      .optional()
      .describe("Encoding of the provided content. Default 'utf8'. Use 'base64' for binary data."),
    expectedEtag: z
      .string()
      .optional()
      .describe(
        "Optional optimistic-concurrency check (from stat or read_file): the update fails with a " +
          'conflict error if this does not match the file\'s current etag. Format: "<size>-<mtimeMs>".',
      ),
  };
  server.registerTool(
    "update_file",
    {
      title: "Update file",
      description:
        "Replace the content of an existing regular file inside this token's root. The write is " +
        "atomic (temp file + rename) so concurrent readers never see partial content. Supports an " +
        "expectedEtag for optimistic concurrency. Content up to the configured MCP limit " +
        "(1 MB by default). Requires the 'update' permission.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "update_file", {
      pathOf: (args) => ctx.safeFs.validateRel(args.path ?? ""),
      bytesOf: (args) => decodeContent(args.content, args.encoding ?? "utf8").length,
      run: async (args) => {
        requirePermission(ctx, "update");
        const rel = ctx.safeFs.validateRel(args.path ?? "");
        if (rel === "") {
          throw fsError("InvalidPath", "invalid path: cannot update the root", rel);
        }
        const cur = await ctx.safeFs.statEntry(rel);
        if (cur === null) {
          throw fsError("NotFound", `not found: ${relForMessage(rel)}`, rel);
        }
        if (cur.type !== "file") {
          throw fsError("NotAFile", `${relForMessage(rel)} is not a regular file`, rel);
        }
        if (args.expectedEtag !== undefined) {
          const current = cur.etag ?? "";
          if (!etagMatches(args.expectedEtag, current)) {
            throw fsError(
              "Conflict",
              `etag conflict: expected ${formatEtag(args.expectedEtag)}, current is ${current}`,
              rel,
            );
          }
        }
        const data = decodeContent(args.content, args.encoding ?? "utf8");
        if (data.length > ctx.limits.mcpMaxFileBytes) {
          throw fsError(
            "TooLarge",
            `${relForMessage(rel)} is ${data.length} bytes; the MCP limit is ${ctx.limits.mcpMaxFileBytes} bytes`,
            rel,
          );
        }
        const target = await ctx.safeFs.openWriteStream(rel, "replace");
        try {
          await target.handle.write(data);
          await target.commit();
        } catch (err) {
          await target.abort();
          throw err;
        }
        return textResult({ path: rel, size: data.length });
      },
    }),
  );
}
