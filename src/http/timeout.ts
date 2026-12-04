import type { RequestHandler } from "express";

/**
 * Request-deadline middleware (brief section 10): 60 s for MCP, longer
 * (fileTimeoutMs) for streamed file transfers. When the deadline hits, the
 * socket is destroyed: in-flight handlers notice the closed response and clean
 * up (e.g. abort temp files during uploads).
 */
export function createTimeoutMiddleware(timeoutMs: number): RequestHandler {
  return (req, res, next) => {
    const timer = setTimeout(
      () => {
        if (!res.writableEnded) {
          res.destroy();
          req.destroy();
        }
      },
      Math.max(1, timeoutMs),
    );
    const clear = (): void => {
      clearTimeout(timer);
    };
    res.on("close", clear);
    res.on("finish", clear);
    next();
  };
}
