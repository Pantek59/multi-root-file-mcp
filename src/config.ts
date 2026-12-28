/**
 * Configuration loading and startup validation (brief section 3 and 14).
 *
 * The config file is read once at startup. The process must exit with a clear
 * message on any validation error - loadConfig() throws ConfigError.
 */
import { promises as fs } from "node:fs";
import path from "node:path";
import { z } from "zod";

export const PERMISSIONS = ["read", "create", "update", "delete"] as const;
export type Permission = (typeof PERMISSIONS)[number];

export const RESERVED_PUBLIC_KEYS = new Set(["mcp", "files", "health"]);

const permissionSchema = z.enum(PERMISSIONS);

const serverSchema = z
  .strictObject({
    host: z.string().default("127.0.0.1"),
    port: z.number().int().min(1).max(65535).default(3000),
    /** true: trust exactly one reverse-proxy hop for X-Forwarded-For. */
    trustProxy: z.boolean().default(true),
    /**
     * Base URL advertised in tool hints (e.g. the /files endpoint).
     * Defaults to http://127.0.0.1:<port> when absent.
     */
    publicBaseUrl: z
      .string()
      .refine(
        (v) => {
          try {
            const u = new URL(v);
            return (
              ((u.protocol === "http:" || u.protocol === "https:") && !u.pathname) ||
              u.pathname === "/"
            );
          } catch {
            return false;
          }
        },
        { message: "publicBaseUrl must be an http(s) origin" },
      )
      .optional(),
    /** Section 14: create a missing rootPath at startup instead of failing. */
    createMissingRoots: z.boolean().default(false),
    /** Request timeout for MCP requests (brief section 10). */
    mcpTimeoutMs: z.number().int().positive().default(60_000),
    /** Request timeout for streamed file transfers (longer by design). */
    fileTimeoutMs: z.number().int().positive().default(300_000),
    rateLimit: z
      .strictObject({
        enabled: z.boolean().default(true),
        windowMs: z.number().int().positive().default(60_000),
        maxFailures: z.number().int().positive().default(20),
      })
      .default({}),
  })
  .default({});

const limitsSchema = z
  .strictObject({
    mcpMaxFileBytes: z.number().int().positive().default(1048576),
    httpMaxFileBytes: z.number().int().positive().default(10485760),
  })
  .default({});

/**
 * A bare hostname: dot-separated labels of [a-z0-9-], each 1-63 chars, no
 * scheme/port/wildcard/trailing dot, at most 253 chars in total.
 */
const HOSTNAME_LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

function isValidHostname(v: string): boolean {
  if (v.length === 0 || v.length > 253) return false;
  return v.split(".").every((label) => HOSTNAME_LABEL.test(label));
}

const publicServingSchema = z
  .strictObject({
    cspSandbox: z.boolean().default(true),
    /**
     * Optional suffix for per-root subdomain hosting: every root that has a
     * publicAlias is additionally served at https://<alias>.<hostSuffix>/ with
     * its own real origin (no CSP sandbox; full JS/cookies/localStorage).
     * The suffix must be delegated to the server (wildcard DNS + TLS).
     */
    hostSuffix: z
      .string()
      .refine((v) => isValidHostname(v.toLowerCase()), {
        message:
          "hostSuffix must be a bare hostname (dot-separated labels of [a-z0-9-], 1-63 chars each, no scheme/port/wildcard/trailing dot)",
      })
      .transform((v) => v.toLowerCase())
      .optional(),
  })
  .default({});

const rootSchema = z.strictObject({
  name: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]*$/, "root name must be identifier-like"),
  /** sha256:<64 hex chars> - raw tokens are never stored. */
  tokenHash: z.string().regex(/^sha256:[0-9a-f]{64}$/, "tokenHash must be sha256:<64 hex chars>"),
  /** Absolute container path. Validated against the filesystem at startup. */
  rootPath: z.string().startsWith("/"),
  permissions: z.array(permissionSchema).min(1, "at least one permission"),
  /** Optional base64url public key (>= 22 chars => >= 128 bits entropy). */
  publicKey: z
    .string()
    .regex(/^[A-Za-z0-9_-]{22,}$/, "publicKey must be base64url with >= 22 chars")
    .refine((v) => !RESERVED_PUBLIC_KEYS.has(v), {
      message: "publicKey must not equal a reserved segment (mcp, files, health)",
    })
    .optional(),
  /**
   * Optional human-friendly public URL segment (e.g. "team-a"). Enumerable by
   * design; a random publicKey must exist alongside it. Requires publicKey.
   */
  publicAlias: z
    .string()
    .max(64)
    .regex(/^[a-z0-9][a-z0-9-]*$/, "publicAlias must be lowercase [a-z0-9-]")
    .refine((v) => !RESERVED_PUBLIC_KEYS.has(v), {
      message: "publicAlias must not equal a reserved segment (mcp, files, health)",
    })
    .optional(),
  deniedGlobs: z.array(z.string().min(1)).optional(),
});

const configSchema = z.strictObject({
  server: serverSchema,
  limits: limitsSchema,
  publicServing: publicServingSchema,
  roots: z.array(rootSchema).max(1000),
});

export type ConfigRootRaw = z.infer<typeof rootSchema>;
export type ConfigRoot = {
  name: string;
  tokenHash: string;
  tokenDigest: Buffer;
  /** Real path (post-symlink) of the root directory; all checks use this. */
  rootRealPath: string;
  permissions: ReadonlySet<Permission>;
  publicKey?: string;
  publicAlias?: string;
  deniedGlobs: readonly string[];
};

export type Config = {
  server: {
    host: string;
    port: number;
    trustProxy: boolean;
    publicBaseUrl: string;
    createMissingRoots: boolean;
    mcpTimeoutMs: number;
    fileTimeoutMs: number;
    rateLimit: { enabled: boolean; windowMs: number; maxFailures: number };
  };
  limits: { mcpMaxFileBytes: number; httpMaxFileBytes: number };
  publicServing: { cspSandbox: boolean; hostSuffix?: string };
  roots: ConfigRoot[];
};

export interface ConfigLoadOptions {
  env?: NodeJS.ProcessEnv;
  /** Overrides CONFIG_PATH (used by the CLI validate-config). */
  configPath?: string;
}

export class ConfigError extends Error {
  readonly issues: readonly string[];
  constructor(issues: readonly string[]) {
    super(
      issues.length === 1
        ? (issues[0] ?? "config error")
        : `config errors:\n  - ${issues.join("\n  - ")}`,
    );
    this.name = "ConfigError";
    this.issues = issues;
  }
}

function emptyToUndefined(v: string | undefined): string | undefined {
  return v !== undefined && v !== "" ? v : undefined;
}

function readSources(opts: ConfigLoadOptions): { path?: string; inline?: string } {
  const env = opts.env ?? process.env;
  const configPath = opts.configPath ?? emptyToUndefined(env.CONFIG_PATH);
  const inline = emptyToUndefined(env.CONFIG_JSON);
  if (configPath !== undefined && inline !== undefined) {
    throw new ConfigError(["CONFIG_PATH and CONFIG_JSON are mutually exclusive; set exactly one."]);
  }
  return { path: configPath, inline };
}

/**
 * Load, validate and check the configuration. Filesystem checks are performed
 * against each rootPath (realpath, directory check, R_OK|W_OK access).
 */
export async function loadConfig(opts: ConfigLoadOptions = {}): Promise<Config> {
  const { path: configPath, inline } = readSources(opts);
  const env = opts.env ?? process.env;

  let text: string;
  let sourceDesc: string;
  if (inline !== undefined) {
    text = inline;
    sourceDesc = "CONFIG_JSON";
  } else {
    const file = configPath ?? "./config.json";
    sourceDesc = file;
    try {
      text = await fs.readFile(file, "utf8");
    } catch (err) {
      const reason =
        err instanceof Error && "code" in err
          ? String((err as { code?: unknown }).code)
          : String(err);
      throw new ConfigError([
        `cannot read config file ${file} (${reason}); set CONFIG_PATH or CONFIG_JSON`,
      ]);
    }
  }

  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (err) {
    throw new ConfigError([
      `${sourceDesc} is not valid JSON: ${err instanceof Error ? err.message : String(err)}`,
    ]);
  }

  const parsed = configSchema.safeParse(json);
  if (!parsed.success) {
    throw new ConfigError(
      parsed.error.issues.map(
        (i) => `${sourceDesc}: ${i.path.join(".") || "(root)"}: ${i.message}`,
      ),
    );
  }

  const issues: string[] = [];
  const server = parsed.data.server;

  // HOST/PORT environment variables override the config file.
  let host = server.host;
  let port = server.port;
  const envHost = emptyToUndefined(env.HOST);
  const envPort = emptyToUndefined(env.PORT);
  if (envHost !== undefined) host = envHost;
  if (envPort !== undefined) {
    const p = Number.parseInt(envPort, 10);
    if (Number.isNaN(p) || p < 1 || p > 65535) {
      issues.push(`PORT environment variable is not a valid port: "${envPort}"`);
    } else {
      port = p;
    }
  }

  const publicBaseUrl = server.publicBaseUrl ?? `http://127.0.0.1:${port}`;

  // Guard against a hostSuffix that would shadow the advertised main origin:
  // every host under (and including) the suffix is public-app space served
  // without the key segment, so key/alias path serving on a main host inside
  // the suffix would turn into uniform 404s.
  const hostSuffix = parsed.data.publicServing.hostSuffix;
  if (hostSuffix !== undefined) {
    const baseHost = new URL(publicBaseUrl).hostname.toLowerCase();
    if (baseHost === hostSuffix || baseHost.endsWith(`.${hostSuffix}`)) {
      issues.push(
        `server.publicBaseUrl host "${baseHost}" is inside publicServing.hostSuffix "${hostSuffix}"; ` +
          "the main origin must not be part of the subdomain space - use a dedicated suffix (e.g. apps.<domain>)",
      );
    }
  }

  // Per-root filesystem + uniqueness validation.
  const roots: ConfigRoot[] = [];
  const seenTokenHash = new Map<string, string>();
  const seenPublicKey = new Map<string, string>();
  const seenPublicAlias = new Map<string, string>();
  const seenRealPath = new Map<string, string>();
  const seenNames = new Set<string>();

  for (const raw of parsed.data.roots) {
    if (seenNames.has(raw.name)) {
      issues.push(`duplicate root name: ${raw.name}`);
    }
    seenNames.add(raw.name);

    const owner = seenTokenHash.get(raw.tokenHash);
    if (owner !== undefined) {
      issues.push(
        `duplicate tokenHash on roots "${owner}" and "${raw.name}"; one token maps to exactly one root`,
      );
    } else {
      seenTokenHash.set(raw.tokenHash, raw.name);
    }

    if (raw.publicKey !== undefined) {
      const pk = seenPublicKey.get(raw.publicKey);
      if (pk !== undefined) {
        issues.push(`duplicate publicKey on roots "${pk}" and "${raw.name}"`);
      } else {
        seenPublicKey.set(raw.publicKey, raw.name);
      }
      const aliasOwner = seenPublicAlias.get(raw.publicKey);
      if (aliasOwner !== undefined) {
        issues.push(
          `publicKey of root "${raw.name}" collides with the publicAlias of root "${aliasOwner}"`,
        );
      }
    }

    if (raw.publicAlias !== undefined) {
      if (raw.publicKey === undefined) {
        issues.push(
          `root "${raw.name}": publicAlias requires a publicKey (the random key stays mandatory)`,
        );
      }
      const alias = seenPublicAlias.get(raw.publicAlias);
      if (alias !== undefined) {
        issues.push(`duplicate publicAlias on roots "${alias}" and "${raw.name}"`);
      } else {
        seenPublicAlias.set(raw.publicAlias, raw.name);
      }
      const keyOwner = seenPublicKey.get(raw.publicAlias);
      if (keyOwner !== undefined) {
        issues.push(
          `publicAlias of root "${raw.name}" collides with the publicKey of root "${keyOwner}"`,
        );
      }
    }

    const permissions = new Set(raw.permissions);

    let realPath: string | undefined;
    if (!path.isAbsolute(raw.rootPath)) {
      issues.push(`root "${raw.name}": rootPath must be an absolute path`);
    } else {
      realPath = await resolveRootPath(raw, server.createMissingRoots, issues);
    }

    if (realPath !== undefined) {
      const dup = seenRealPath.get(realPath);
      if (dup !== undefined) {
        issues.push(
          `root "${raw.name}" resolves to the same directory (${realPath}) as root "${dup}"`,
        );
      } else {
        seenRealPath.set(realPath, raw.name);
      }

      try {
        await fs.access(realPath, fs.constants.R_OK | fs.constants.W_OK);
      } catch {
        issues.push(
          `root "${raw.name}": directory ${realPath} is not readable/writable by the server process` +
            ` (container runs as UID/GID 10001; fix ownership or set a matching user: in compose)`,
        );
      }
    }

    roots.push({
      name: raw.name,
      tokenHash: raw.tokenHash,
      tokenDigest: Buffer.from(raw.tokenHash.slice("sha256:".length), "hex"),
      rootRealPath: realPath ?? raw.rootPath,
      permissions,
      ...(raw.publicKey !== undefined ? { publicKey: raw.publicKey } : {}),
      ...(raw.publicAlias !== undefined ? { publicAlias: raw.publicAlias } : {}),
      deniedGlobs: raw.deniedGlobs ?? [],
    });
  }

  // No root may sit inside another root (or be identical).
  for (let i = 0; i < roots.length; i++) {
    const a = roots[i];
    if (a === undefined || a.rootRealPath === undefined) continue;
    for (let j = i + 1; j < roots.length; j++) {
      const b = roots[j];
      if (b === undefined) continue;
      const aInB = isInside(a.rootRealPath, b.rootRealPath);
      const bInA = isInside(b.rootRealPath, a.rootRealPath);
      if (aInB === "equal") {
        // Already reported as duplicate above.
      } else if (aInB) {
        issues.push(
          `root "${a.name}" (${a.rootRealPath}) is inside root "${b.name}" (${b.rootRealPath})`,
        );
      } else if (bInA) {
        issues.push(
          `root "${b.name}" (${b.rootRealPath}) is inside root "${a.name}" (${a.rootRealPath})`,
        );
      }
    }
  }

  if (issues.length > 0) {
    throw new ConfigError(issues);
  }

  return {
    server: {
      host,
      port,
      trustProxy: server.trustProxy,
      publicBaseUrl,
      createMissingRoots: server.createMissingRoots,
      mcpTimeoutMs: server.mcpTimeoutMs,
      fileTimeoutMs: server.fileTimeoutMs,
      rateLimit: server.rateLimit,
    },
    limits: parsed.data.limits,
    publicServing: parsed.data.publicServing,
    roots,
  };
}

async function resolveRootPath(
  raw: ConfigRootRaw,
  createMissingRoots: boolean,
  issues: string[],
): Promise<string | undefined> {
  try {
    const stat = await fs.stat(raw.rootPath).catch((err: NodeJS.ErrnoException) => {
      if (err.code === "ENOENT" && createMissingRoots) {
        return fs
          .mkdir(raw.rootPath, { recursive: true, mode: 0o750 })
          .then(() => fs.stat(raw.rootPath));
      }
      throw err;
    });
    if (!stat.isDirectory()) {
      issues.push(`root "${raw.name}": rootPath ${raw.rootPath} is not a directory`);
      return undefined;
    }
    const real = await fs.realpath(raw.rootPath);
    if (raw.rootPath === "/") {
      // Serving the entire filesystem is almost never intended; allowed but noted.
      issues.push(
        `root "${raw.name}": rootPath "/" serves the whole filesystem - probably unintended`,
      );
    }
    return real;
  } catch (err) {
    const code =
      err instanceof Error && "code" in err ? String((err as { code?: unknown }).code) : "ERROR";
    if (code === "ENOENT") {
      issues.push(
        `root "${raw.name}": rootPath ${raw.rootPath} does not exist` +
          (createMissingRoots
            ? ""
            : " (set server.createMissingRoots=true to create it at startup)"),
      );
    } else {
      issues.push(`root "${raw.name}": cannot access rootPath ${raw.rootPath} (${code})`);
    }
    return undefined;
  }
}

/** Classification containment: "equal" | true (a inside b) | false. */
function isInside(a: string, b: string): boolean | "equal" {
  const rel = path.relative(b, a);
  if (rel === "") return "equal";
  if (rel === ".." || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    return false;
  }
  return true;
}
