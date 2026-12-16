/**
 * CLI (brief section 9):
 *   npm run cli -- generate-token
 *   npm run cli -- generate-key
 *   npm run cli -- add-root --name <n> --path <p> --permissions read,create,update,delete [--public]
 *   npm run cli -- validate-config [--config <path>]
 */
import { randomBytes } from "node:crypto";
import { pathToFileURL } from "node:url";
import { hashToken } from "./auth.js";
import { loadConfig, PERMISSIONS, ConfigError } from "./config.js";
import type { Permission } from "./config.js";

export function generateToken(): { token: string; tokenHash: string } {
  const token = `mcp_${randomBytes(32).toString("base64url")}`;
  return { token, tokenHash: hashToken(token) };
}

export function generateKey(bytes = 24): string {
  return randomBytes(bytes).toString("base64url");
}

function parsePermissions(raw: string): Permission[] {
  const parts = raw
    .split(",")
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  const invalid = parts.filter((p) => !(PERMISSIONS as readonly string[]).includes(p));
  if (invalid.length > 0 || parts.length === 0) {
    throw new Error(
      `invalid permissions "${raw}"; allowed: ${PERMISSIONS.join(", ")} (comma separated, at least one)`,
    );
  }
  return [...new Set(parts)] as Permission[];
}

interface FlagValues {
  name: string;
  path: string;
  permissions: string;
  public: boolean;
  alias: string;
  config: string;
}

function parseFlags(args: readonly string[]): Partial<FlagValues> {
  const flags: Partial<FlagValues> = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    const takeValue = (flag: string): string => {
      const eq = flag.indexOf("=");
      if (eq !== -1) return flag.slice(eq + 1);
      const next = args[++i];
      if (next === undefined) throw new Error(`missing value for ${flag}`);
      return next;
    };
    if (arg.startsWith("--name")) flags.name = takeValue(arg);
    else if (arg.startsWith("--path")) flags.path = takeValue(arg);
    else if (arg.startsWith("--permissions")) flags.permissions = takeValue(arg);
    else if (arg === "--public") flags.public = true;
    else if (arg.startsWith("--alias")) flags.alias = takeValue(arg);
    else if (arg.startsWith("--config")) flags.config = takeValue(arg);
    else throw new Error(`unknown argument: ${arg}`);
  }
  return flags;
}

function newRootEntry(flags: Partial<FlagValues>): {
  entry: Record<string, unknown>;
  token: string;
  key?: string;
} {
  const name = flags.name;
  const path = flags.path;
  if (name === undefined || name.length === 0) throw new Error("--name is required");
  if (path === undefined || path.length === 0) throw new Error("--path is required");
  if (!path.startsWith("/")) throw new Error("--path must be an absolute path");
  const permissions = parsePermissions(flags.permissions ?? "read,create,update,delete");
  if (flags.alias !== undefined && flags.public !== true) {
    throw new Error(
      "--alias requires --public (a random publicKey must exist alongside the alias)",
    );
  }
  if (
    flags.alias !== undefined &&
    (flags.alias.length > 64 || !/^[a-z0-9][a-z0-9-]*$/.test(flags.alias))
  ) {
    throw new Error(
      `invalid alias "${flags.alias}"; must be lowercase [a-z0-9-], max 64 characters`,
    );
  }
  const { token, tokenHash } = generateToken();
  const entry: Record<string, unknown> = {
    name,
    tokenHash,
    rootPath: path,
    permissions,
  };
  if (flags.public === true) {
    const key = generateKey();
    entry.publicKey = key;
    if (flags.alias !== undefined) entry.publicAlias = flags.alias;
    return { entry, token, key };
  }
  return { entry, token };
}

const USAGE = `Usage: npm run cli -- <command>
Commands:
  generate-token                      Print a new Bearer token and its sha256 hash.
  generate-key                        Print a new base64url public key (24 random bytes).
  add-root --name <n> --path <p> [--permissions read,create,update,delete] [--public] [--alias <a>]
                                      Print a new token (once) and the JSON config entry.
                                      --alias adds a human-friendly public URL segment
                                      (lowercase [a-z0-9-]); requires --public.
  validate-config [--config <path>]   Load the config and run all startup checks.
`;

export async function runCli(argv: readonly string[]): Promise<number> {
  const command = argv[0];
  const rest = argv.slice(1);
  try {
    switch (command) {
      case "generate-token": {
        const { token, tokenHash } = generateToken();

        console.log(`token: ${token}`);

        console.log(`tokenHash: ${tokenHash}`);

        console.log("Store the token now - it is not stored on the server.");
        return 0;
      }
      case "generate-key": {
        console.log(generateKey());
        return 0;
      }
      case "add-root": {
        const { entry, token, key } = newRootEntry(parseFlags(rest));

        console.log(`token (store it now, shown once): ${token}`);
        if (key !== undefined) {
          console.log(`publicKey: ${key}`);
          const alias = (entry as { publicAlias?: string }).publicAlias;
          if (alias !== undefined) {
            console.log(`publicAlias: ${alias}`);
          }
        }

        console.log("Add this entry to the roots array in your config:");

        console.log(JSON.stringify(entry, null, 2));
        return 0;
      }
      case "validate-config": {
        const flags = parseFlags(rest);
        const config = await loadConfig({ env: process.env, configPath: flags.config });

        console.log(`config valid: ${config.roots.length} root(s)`);
        for (const root of config.roots) {
          console.log(
            `  ${root.name}: ${root.rootRealPath} [${[...root.permissions].join(", ")}]` +
              `${root.publicKey !== undefined ? " public" : ""}` +
              `${root.publicAlias !== undefined ? ` (alias ${root.publicAlias})` : ""}`,
          );
        }
        return 0;
      }
      case undefined:
      case "help":
      case "--help":
      case "-h":
        console.log(USAGE);
        return command === undefined ? 2 : 0;
      default:
        console.error(USAGE);
        return 2;
    }
  } catch (err) {
    if (err instanceof ConfigError) {
      console.error(err.message);
      return 1;
    }

    console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

const isMain =
  process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  void runCli(process.argv.slice(2)).then((code) => process.exit(code));
}
