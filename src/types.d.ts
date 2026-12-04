import type { AuthContext } from "./auth.js";
import type { SafeFs } from "./safeFs.js";

declare module "express-serve-static-core" {
  interface Locals {
    auth?: AuthContext;
    safeFs?: SafeFs;
    requestId?: string;
  }
  interface Request {
    requestId?: string;
  }
}

export {};
