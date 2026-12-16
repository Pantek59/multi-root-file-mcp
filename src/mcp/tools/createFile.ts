import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { fsError } from "../../errors.js";
import {
  PATH_DESCRIPTION,
  filesEndpointHint,
  requirePermission,
  textResult,
  toolCallback,
} from "./shared.js";
import type { ToolContext } from "./shared.js";

/** Decode tool input content to bytes, measuring the DECODED size. */
export function decodeContent(content: string, encoding: "utf8" | "base64"): Buffer {
  if (encoding === "base64") {
    return Buffer.from(content, "base64");
  }
  return Buffer.from(content, "utf8");
}

export function registerCreateFile(server: McpServer, ctx: ToolContext): void {
  const shape = {
    path: z
      .string()
      .describe(
        `${PATH_DESCRIPTION} The file must NOT exist yet; the parent directory must exist.`,
      ),
    content: z.string().describe("File content (see encoding)."),
    encoding: z
      .enum(["utf8", "base64"])
      .optional()
      .describe("Encoding of the provided content. Default 'utf8'. Use 'base64' for binary data."),
  };
  server.registerTool(
    "create_file",
    {
      title: "Create file",
      description:
        "Create a new regular file with the given content inside this token's root. Fails if the " +
        "path already exists, or if the parent directory does not exist (no implicit creation). " +
        `Content up to the MCP limit (${ctx.limits.mcpMaxFileBytes} bytes by default); larger ` +
        "uploads belong on the HTTP endpoint with the same Bearer token: " +
        `PUT ${ctx.publicBaseUrl}/files/<path> (raw body, streamed). Creation is race-safe ` +
        "(exactly one caller wins). Requires the 'create' permission.",
      inputSchema: shape,
    },
    toolCallback(shape, ctx, "create_file", {
      pathOf: (args) => ctx.safeFs.validateRel(args.path ?? ""),
      bytesOf: (args) => decodeContent(args.content, args.encoding ?? "utf8").length,
      run: async (args) => {
        requirePermission(ctx, "create");
        const rel = ctx.safeFs.validateRel(args.path ?? "");
        if (rel === "") {
          throw fsError("InvalidPath", "invalid path: cannot create the root", rel);
        }
        const data = decodeContent(args.content, args.encoding ?? "utf8");
        try {
          const out = await writeNewFile(ctx, rel, data);
          return textResult(out);
        } catch (err) {
          return {
            content: [{ type: "text", text: filesEndpointHint(err, ctx, "PUT") }],
            isError: true,
          };
        }
      },
    }),
  );
}

/** Shared by create_file and the write path of update_file. */
export async function writeNewFile(
  ctx: ToolContext,
  rel: string,
  data: Buffer,
): Promise<{ path: string; size: number }> {
  if (data.length > ctx.limits.mcpMaxFileBytes) {
    throw fsError(
      "TooLarge",
      `${rel} is ${data.length} bytes; the MCP limit is ${ctx.limits.mcpMaxFileBytes} bytes`,
      rel,
    );
  }
  const target = await ctx.safeFs.openWriteStream(rel, "create");
  try {
    await target.handle.write(data);
    await target.commit();
  } catch (err) {
    await target.abort();
    throw err;
  }
  return { path: rel, size: data.length };
}
