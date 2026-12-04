/**
 * MCP endpoint: Streamable HTTP transport in stateless mode (brief section 5).
 *
 * Each POST /mcp request creates a fresh McpServer + StreamableHTTPServerTransport
 * (sessionIdGenerator: undefined) with the tool set bound to the authenticated
 * root context, and both are closed when the response ends.
 */
import express, { Router, type RequestHandler } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import type { Config } from "../config.js";
import type { AuthContext } from "../auth.js";
import type { SafeFs } from "../safeFs.js";
import type { AuditLogger } from "../audit.js";
import type { ToolContext } from "./tools/shared.js";
import { COPY_TOTAL_CAP_MULTIPLIER } from "./tools/shared.js";
import { registerListDirectory } from "./tools/listDirectory.js";
import { registerStat } from "./tools/stat.js";
import { registerReadFile } from "./tools/readFile.js";
import { registerCreateFile } from "./tools/createFile.js";
import { registerUpdateFile } from "./tools/updateFile.js";
import { registerDelete } from "./tools/deleteEntry.js";
import { registerCreateDirectory } from "./tools/createDirectory.js";
import { registerMove } from "./tools/move.js";
import { registerCopy } from "./tools/copy.js";
import { createTimeoutMiddleware } from "../http/timeout.js";

export interface McpRouterDeps {
  requireAuth: RequestHandler;
  /** SafeFs bound to the authenticated root (cached per root). */
  safeFs: (ctx: AuthContext) => SafeFs;
  config: Config;
  audit: AuditLogger;
}

export function createMcpRouter(deps: McpRouterDeps): Router {
  const router = Router();
  router.use(deps.requireAuth);

  // Body limit derived from mcpMaxFileBytes x 1.4 (base64/JSON overhead) plus a
  // fixed overhead budget for the rest of the JSON-RPC envelope.
  const bodyLimit = Math.ceil(deps.config.limits.mcpMaxFileBytes * 1.4) + 64 * 1024;
  // Parse every POST body as JSON (type: () => true) so the limit always
  // applies regardless of a missing/odd Content-Type.
  router.use(express.json({ limit: bodyLimit, type: () => true }) as unknown as RequestHandler);
  router.use(createTimeoutMiddleware(deps.config.server.mcpTimeoutMs));

  // Only POST on exactly /mcp.
  router.use((req, res, next) => {
    if (req.path !== "/" && req.path !== "") {
      res.status(404).json({ error: "not found" });
      return;
    }
    if (req.method === "GET" || req.method === "DELETE") {
      res.set("Allow", "POST");
      res.status(405).json({ error: "method not allowed" });
      return;
    }
    if (req.method !== "POST") {
      res.set("Allow", "POST");
      res.status(405).json({ error: "method not allowed" });
      return;
    }
    next();
  });

  router.post("/", async (req, res, next) => {
    try {
      const auth = res.locals.auth as AuthContext;
      const toolCtx: ToolContext = {
        safeFs: deps.safeFs(auth),
        rootName: auth.rootName,
        permissions: auth.permissions,
        limits: {
          mcpMaxFileBytes: deps.config.limits.mcpMaxFileBytes,
          httpMaxFileBytes: deps.config.limits.httpMaxFileBytes,
          copyTotalCap: deps.config.limits.httpMaxFileBytes * COPY_TOTAL_CAP_MULTIPLIER,
        },
        publicBaseUrl: deps.config.server.publicBaseUrl,
        audit: deps.audit,
        ip: req.ip ?? "unknown",
      };

      const server = new McpServer(
        { name: "mcp-fileserver", version: "1.0.0" },
        { instructions: "File tools scoped to one pre-configured root folder per bearer token." },
      );
      registerListDirectory(server, toolCtx);
      registerStat(server, toolCtx);
      registerReadFile(server, toolCtx);
      registerCreateFile(server, toolCtx);
      registerUpdateFile(server, toolCtx);
      registerDelete(server, toolCtx);
      registerCreateDirectory(server, toolCtx);
      registerMove(server, toolCtx);
      registerCopy(server, toolCtx);

      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
      });
      res.on("close", () => {
        void transport.close().catch(() => undefined);
        void server.close().catch(() => undefined);
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      deps.audit.logger.error({
        kind: "mcpTransportError",
        msg: err instanceof Error ? err.message : String(err),
      });
      next(err);
    }
  });

  return router;
}
