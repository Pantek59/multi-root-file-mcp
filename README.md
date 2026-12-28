# MCP File Server

An internal test project: a TypeScript Node.js (20+) server that gives authenticated
clients CRUD access to one pre-configured folder per Bearer token, exposing three
surfaces from **one Express app on one port**:

1. **`POST /mcp`** — MCP (Streamable HTTP, stateless mode) file tools for small files.
2. **`/files/<path>`** — Bearer-authenticated upload/download for larger files (up to 10 MB).
3. **`/<publicKey>/<path>`** — public read-only serving for roots that opt in with a random public key.

The server is meant to run **behind a reverse proxy that terminates TLS**, bound to
localhost by default. Static Bearer tokens only — no OAuth, no token expiry, no
revocation, no rotation. Config changes require a restart.

## Contents

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [CLI](#cli)
- [The three surfaces](#the-three-surfaces)
- [Path rules](#path-rules)
- [Permission mapping](#permission-mapping)
- [Size limits and ETags](#size-limits-and-etags)
- [Filesystem safety](#filesystem-safety)
- [Denying paths](#denying-paths)
- [Audit log](#audit-log)
- [Rate limiting](#rate-limiting)
- [Reverse-proxy requirements](#reverse-proxy-requirements)
- [Docker deployment](#docker-deployment)
- [Releases and container images](#releases-and-container-images)
- [Development](#development)
- [Known limitations and decisions](#known-limitations-and-decisions)

## Quick start

```bash
npm install
npm run build

# create a token + config entry
npm run cli -- generate-token
npm run cli -- add-root --name team-a --path /tmp/team-a --permissions read,create,update,delete --public
# prints the token once and a JSON entry; paste the entry into config.json

npm start   # serves on 127.0.0.1:3000, reads ./config.json
curl http://127.0.0.1:3000/health   # -> {"status":"ok"}
```

A runnable example config with a demo token is in [`config.example.json`](./config.example.json).
The demo token is `mcp_demo_change_me_Ev0mJkvHpUKyyzBWZYE-gyesrLE` — **replace it** with your
own (`npm run cli -- generate-token`) before any real use. A Docker-flavoured example
is in [`config.docker.example.json`](./config.docker.example.json).

## Configuration

Loaded **once at startup** from exactly one of:

- `CONFIG_PATH` — path to a JSON file (default `./config.json`),
- `CONFIG_JSON` — the whole config as an inline JSON string (Docker stacks without mounts).

Setting both is a startup error. `HOST` and `PORT` environment variables override
`server.host`/`server.port`. Validation errors (Zod, strict) abort startup with a
clear message.

```jsonc
{
  "server": {
    "host": "127.0.0.1", // default; non-loopback warns unless HOST is set
    "port": 3000, // default 3000
    "trustProxy": true, // trust exactly ONE reverse-proxy hop for X-Forwarded-For
    "publicBaseUrl": "http://localhost:3000", // optional; advertised in tool hints
    "createMissingRoots": false, // Docker: create missing rootPath at startup (mode 0750)
    "mcpTimeoutMs": 60000, // request timeout for MCP
    "fileTimeoutMs": 300000, // request timeout for streamed transfers (default 5 min)
    "rateLimit": { "enabled": true, "windowMs": 60000, "maxFailures": 20 },
  },
  "limits": {
    "mcpMaxFileBytes": 1048576, // per file via MCP (decoded bytes)
    "httpMaxFileBytes": 10485760, // per file via /files (streamed bytes)
  },
  "publicServing": {
    "cspSandbox": true, // sandbox key/alias path serving (shared main origin)
    // "hostSuffix": "apps.example.com", // opt-in per-root subdomain hosting (own origin)
  },
  "roots": [
    {
      "name": "team-a", // unique identifier-like name
      "tokenHash": "sha256:<64 hex>", // raw tokens are never stored
      "rootPath": "/data/team-a", // absolute; must exist & be a directory
      "permissions": ["read", "create", "update", "delete"], // non-empty subset
      "publicKey": "YHk2Xosv9f37XoaNaOKfUsY-ogi1gqPX", // optional; >= 22 base64url chars (128 bit)
      "publicAlias": "team-a", // optional; lowercase [a-z0-9-]; friendly public URL, requires publicKey
      "deniedGlobs": [".git/**", ".env"], // optional
    },
  ],
}
```

Startup checks: root paths are resolved to their **realpath** (all later checks use
that); duplicates of token hashes, public keys, public aliases, names and root
paths are rejected; **no root may sit inside another**; each root must be
readable/writable by the process (in Docker: UID/GID 10001); public keys and
aliases must not equal the reserved segments `mcp`, `files`, `health`; a
`publicAlias` requires a `publicKey`.

## CLI

```bash
npm run cli -- generate-token        # token (mcp_ + 32 random bytes, base64url) + its sha256 hash
npm run cli -- generate-key          # base64url public key (24 random bytes)
npm run cli -- add-root --name <n> --path <p> [--permissions read,create,update,delete] [--public] [--alias <a>]
npm run cli -- validate-config [--config <path>]
```

`add-root` prints the token once and a ready-to-paste JSON config entry; it never
edits the config file.

## The three surfaces

### 1. MCP: `POST /mcp` (Streamable HTTP, stateless)

- Auth (Bearer) runs **before** the MCP layer; unauthenticated requests never reach the SDK.
- New transport per request with `sessionIdGenerator: undefined`; closed when the response ends.
- `GET /mcp` and `DELETE /mcp` → 405.
- Tool results are JSON-encoded text; errors use `isError: true` with short, actionable
  messages. **No absolute server paths are ever included** — root-relative only.
- The MCP JSON body limit is `mcpMaxFileBytes × 1.4 + 64 KiB`.
- Server `instructions` summarize the surfaces once per connection (root-relative
  path rules, MCP size limit, and the concrete `PUT/GET <publicBaseUrl>/files/<path>`
  pattern with the same Bearer token); `create_file`'s description also names the
  PUT URL for larger uploads.

Nine tools (Zod-validated inputs, full descriptions for LLMs):

| Tool               | Required permission                                            | Notes                                                                       |
| ------------------ | -------------------------------------------------------------- | --------------------------------------------------------------------------- |
| `list_directory`   | read                                                           | `recursive`, `maxEntries` (truncated flag); denied/escaping entries omitted |
| `stat`             | read                                                           | type, size, modifiedMs, etag + mimeType for files                           |
| `read_file`        | read                                                           | `utf8` (fatal decoding — non-UTF-8 refuses and suggests base64) or `base64` |
| `create_file`      | create                                                         | fails if exists; parent must exist; race-safe exclusive creation            |
| `update_file`      | update                                                         | atomic temp+rename; optional `expectedEtag` conflict check                  |
| `delete`           | delete                                                         | directories need `recursive: true`; root itself refused                     |
| `create_directory` | create                                                         | `parents: true` creates levels; idempotent when parents=true                |
| `move`             | delete + create (+update when overwrite hits an existing file) | rename within the root; never overwrites directories                        |
| `copy`             | read + create (+update when overwrite hits an existing file)   | directories need `recursive: true`                                          |

Oversized MCP payloads get a hint naming the HTTP endpoint, e.g.
`GET http://localhost:3000/files/big.bin (Authorization: Bearer <token>)`.

### 2. Authenticated file endpoint: `/files/<path>`

Same root, permissions, path rules and denied globs as the tools. Body parsing is
disabled; the raw stream is piped to disk.

- `PUT /files/<path>`
  - `If-None-Match: *` → create-only (412 if it exists; requires `create`).
  - `If-Match: <etag>` → replace-only if the etag matches (412 otherwise; requires `update`).
  - Neither header → existing file requires `update`, otherwise `create`.
  - Missing parent directory → **409**; parent is not a directory → **409/400**.
  - `Content-Length` over the limit → **413 before reading the body**; oversized
    chunked uploads abort mid-stream with 413. Interrupted uploads leave the
    original file intact and no temp files behind.
  - Response: **201** (created) / **200** (updated) with
    `{"path","size","etag","modifiedMs"}`.
- `GET/HEAD /files/<path>` (requires `read`) — streams with `Content-Type`,
  `Content-Length`, `ETag`, `Last-Modified`, `Accept-Ranges`, single-range
  `Range` support (206/416), `X-Content-Type-Options: nosniff` and
  `Content-Disposition: attachment` on **all** authenticated downloads.
  Directories answer 400 with a hint to use the MCP `list_directory` tool.

Missing/denied/escaping paths all answer the same generic 404 body.

```bash
curl -T big.bin -H "Authorization: Bearer $(cat token.txt)" http://localhost:3000/files/big.bin
curl -o big2.bin -H "Authorization: Bearer $(cat token.txt)" http://localhost:3000/files/big.bin
```

### 3. Public read-only server: `GET/HEAD /<publicKey>/<path>`

- No authentication header; **the key is the credential** (it is a bearer secret in
  the URL and may appear in proxy logs and browser history — accepted for this
  internal test project).
- Opt-in per root; roots without a `publicKey` are not served. Other methods → 405.
- Optional `publicAlias` (lowercase `[a-z0-9-]`, unique, not a reserved segment):
  the same content is additionally served under `/<publicAlias>/<path>` — a
  human-friendly alternative to the random key URL. It is **enumerable by
  design** (not a capability) and requires the `publicKey` to exist.
- Lookup compares the presented key against **every** configured key (constant-time,
  no early exit); unknown keys, missing, denied and escaping paths return the exact
  same 404 body.
- Directory paths serve `index.html` if present, otherwise 404 — **no listings**.
  Directory requests without a trailing slash 301-redirect to the slashed form
  (key preserved), only after the key and directory validated.
- Headers: `Content-Type` by extension, `nosniff`, `ETag`, `Last-Modified`,
  `Accept-Ranges` + single-range support, `Cache-Control: private, max-age=0,
must-revalidate`, `Referrer-Policy: no-referrer`, and
  `Content-Security-Policy: sandbox` when `publicServing.cspSandbox` is true (default).
  Users can write HTML/JS through the tools — the sandbox keeps it from running
  with the server's origin privileges. Subdomain-hosted responses
  (`publicServing.hostSuffix`, see below) carry no CSP sandbox.
- Large files are streamed, never buffered.

```bash
curl -H 'Range: bytes=0-4' http://localhost:3000/<publicKey>/docs/readme.md
```

#### Subdomain hosting: `publicServing.hostSuffix`

SPAs need JavaScript, cookies and `localStorage` — all per-origin, and the
key/alias path surface is sandboxed because it shares the main origin. Set
`publicServing.hostSuffix` to a domain you delegate to the server (wildcard DNS
`*.<hostSuffix>` → reverse proxy, wildcard TLS certificate) and every root with
a `publicAlias` becomes additionally served at
`https://<alias>.<hostSuffix>/<path>` — e.g. alias `team-a` at
`https://team-a.apps.example.com/`:

```jsonc
"publicServing": {
  "cspSandbox": true,
  "hostSuffix": "apps.example.com"
}
```

A root with both key and alias is then reachable three ways: `/<publicKey>/…`
and `/<alias>/…` on the main origin (sandboxed, no JS) and
`https://<alias>.<hostSuffix>/…` (full SPA origin).

- **Real per-app origin**: subdomain responses carry no CSP sandbox — full
  JavaScript, `document.cookie`, `localStorage`/`sessionStorage`. Storage is
  partitioned per subdomain, so apps cannot read each other's data.
- **Same-origin API access**: `/mcp` and `/files` are host-agnostic, so an SPA
  can call them from its own subdomain with its Bearer token; the token never
  crosses into another app's origin.
- **Unknown subdomains** (`nope.apps.example.com`) answer the uniform 404 and
  do **not** count as failed authentications — wildcard-domain scanner traffic
  cannot lock out clients sharing an egress IP.
- **Proxy setup**: forward the original host (nginx:
  `proxy_set_header Host $host;`; the app resolves the host via
  `X-Forwarded-Host` with `server.trustProxy`, one hop). With
  nginx-proxy/acme-companion: `VIRTUAL_HOST=main.example.com,*.apps.example.com`
  plus `TRUST_DOWNSTREAM_PROXY=false`, and for the wildcard certificate a
  DNS-01 challenge (`ACME_CHALLENGE=DNS-01`, `ACMESH_DNS_API_CONFIG` with your
  provider's acme.sh DNS module, `ACME_SINGLE_DOMAIN_CERTS=true` so the
  wildcard gets its own certificate).
- **Finding the DNS provider** (for the wildcard certificate): `dig NS
<domain> +short` shows the authoritative nameservers; match the provider
  against the [acme.sh DNS API list](https://github.com/acmesh-official/acme.sh/wiki/dnsapi)
  (e.g. `dns_cf` Cloudflare, `dns_desec` deSEC, `dns_hetzner`, `dns_inwx`,
  `dns_joker`). Providers without an API: issue the wildcard outside the
  companion (manual DNS-01 TXT records) and drop `*.apps.example.com.crt/.key`
  into the proxy's certs directory; renew manually or via cron.
- `hostSuffix` must be a bare hostname (no scheme/port/wildcard/trailing dot;
  uppercase input is normalized to lowercase). It **may** be a parent of the
  advertised `server.publicBaseUrl` host (e.g. `pantek.ch` with the server at
  `doa.pantek.ch`): the main origin is automatically exempted from subdomain
  routing, so key/alias path serving keeps working there. Any other subdomain
  of the suffix domain answers the uniform 404 — with a domain-wide wildcard,
  other services on that domain should keep their own exact `VIRTUAL_HOST`s
  (nginx exact matches win over the wildcard block).

## Path rules

All tools and both HTTP routes accept root-relative POSIX paths:

- `""` or `"."` means the root; a leading `/` is tolerated and stripped.
- `..` segments, backslashes, NUL bytes, drive letters (`C:`, `d:relative`) are
  rejected; maximum path length 1024, maximum segment length 255.
- Escapes are reported as _not found_ — never as "outside the root".
- Sibling roots (e.g. `/data/team-a` vs `/data/team-ab`) never shadow each other:
  containment is compared with the path separator, and every real path is verified
  against the stored root **realpath**.

## Permission mapping

See the table in the MCP section. A missing permission fails **before** any
filesystem access. For `move`/`copy` with `overwrite: true`, the extra `update`
requirement is decided by a metadata-only existence lookup; the lookup happens
before any content is read or written.

## Size limits and ETags

- MCP: content up to `limits.mcpMaxFileBytes` (decoded bytes for base64 inputs).
- HTTP: up to `limits.httpMaxFileBytes`, enforced on `Content-Length` upfront and
  by counting streamed bytes.
- Directory `copy` and recursive walks are capped at
  **`COPY_TOTAL_BYTES_CAP = httpMaxFileBytes × 10`** and 100 000 entries / 128 levels.
- File ETag = `"size-mtimeMs"` (quoted) — a **weak identifier**, not a content
  hash. Identical across MCP and HTTP, used by If-Match/If-None-Match and
  `update_file.expectedEtag`.

## Filesystem safety

All filesystem access for user paths goes through `src/safeFs.ts` (lint rule +
grep test enforce it). Highlights:

- Existing targets are realpath'd and must equal the root realpath or sit beneath
  it (separator-aware prefix check).
- Symlink loops bounded (max 8 hops); links resolving outside are invisible/refused;
  links resolving inside act on their canonical target.
- Writes: temp file in the target directory, fsync, then `link()` for create-only
  (race-safe) or `rename()` for atomic replace; directory fsync best-effort.
  Temp files (`\.mcpfs-tmp-` + 32 hex) are hidden from listings.
- `O_NOFOLLOW` on opens plus fstat(dev/ino) verification narrow TOCTOU windows.
  Creation uses exclusive flags/link so concurrent creators see exactly one winner.
- Typed errors (`NotFound`, `AlreadyExists`, `PermissionDenied`, `Conflict`,
  `TooLarge`, `InvalidPath`, `NotAFile`, `NotADirectory`, `NotEmpty`) are mapped to
  MCP messages and HTTP statuses in one place.
- Recursive delete pre-scans the subtree and **fails entirely** if a denied path
  would be removed; symlinks are unlinked as links, never followed. Recursive copy
  pre-scans budget and denials before writing anything and rolls back partial
  destinations on failure.

## Denying paths

`deniedGlobs` use picomatch with `dot: true`. Semantics chosen (documented):

- A pattern with a slash keeps picomatch root-anchored semantics: `.git/**` denies
  `.git/...` (and, via the ancestor rule, the `.git` directory itself).
- A **plain name pattern** (no slash, no glob magic) like `.env` or `secrets`
  denies that basename **at any depth** — the intuitive intent.
- A denied path is _non-existent_ for reads/listings/public serving, and refused
  (403/permission error) for writes. A denied ancestor denies the subtree.
- Names are NFC-normalised for matching only; on-disk names are never altered.

## Audit log

Structured JSON lines (pino, `kind: "audit"`): timestamp, `root` (or `"unknown"`),
`surface` (`mcp` | `files` | `public`), `op`, root-relative `path`, `status`,
`bytes`, client `ip`. Public requests include only a 4-character SHA-256
fingerprint of the key. Tokens, public keys and file contents are never logged.
Unexpected errors log details (with a request ID, also returned as
`X-Request-Id` and in the 500 body) — response bodies stay generic.

## Rate limiting

In-memory limiter keyed by client IP (X-Forwarded-For via single-hop proxy trust),
applied to **failed Bearer auth** and **failed public-key lookups**:
`server.rateLimit.maxFailures` (default 20) failures per `windowMs` (default 60 s),
then 429 with `Retry-After`. Successful requests don't count and clear the counter.

## Reverse-proxy requirements

- Forward `X-Forwarded-For`/`X-Forwarded-Proto` (one hop is trusted when
  `server.trustProxy` is true; `true` does **not** mean "trust all").
- Set the proxy's client body size to at least `httpMaxFileBytes`
  (nginx: `client_max_body_size 11m;`).
- Forward the original `Host` (nginx: `proxy_set_header Host $host;`) so
  per-root subdomain routing (`publicServing.hostSuffix`) works; do not let
  clients inject `X-Forwarded-Host` (nginx-proxy: `TRUST_DOWNSTREAM_PROXY=false`).
- Request buffering for `/files` may be disabled if desired
  (nginx: `proxy_request_buffering off;` for that location).
- Use `publicBaseUrl` that matches the externally reachable origin; large-file
  hints in MCP errors point there.

## Docker deployment

```bash
docker build -t mcp-fileserver .
# or use a published CI image (see "Releases and container images"):
docker run --rm -p 127.0.0.1:3000:3000 -v "$PWD/config.json":/config/config.json:ro ghcr.io/pantek59/multi-root-file-mcp:1
# or inline config without any mounts:
docker run --rm -p 127.0.0.1:3000:3000 -e CONFIG_JSON="$(cat config.json)" mcp-fileserver
```

- **Volumes are optional**: without one, data lives in the container's writable
  layer and is lost when the container is removed/recreated (fine for tests).
- `server.createMissingRoots: true` (in `config.docker.example.json`) creates a
  missing `rootPath` at startup (`mkdir -p`, mode 0750) instead of failing; all
  other checks still apply and each creation is logged.
- **Paths in the config are container paths** (`/data/team-a`); map host folders
  onto them with bind mounts or named volumes.
- **Non-root**: the image runs as UID/GID 10001 (build args `APP_UID`/`APP_GID`).
  Bind-mounted roots must be writable by that user
  (`chown -R 10001:10001 ./data/team-a`) or set a matching `user:` in compose.
  Startup verifies R_OK|W_OK and fails with the root's name and an ownership hint.
- **Config delivery**: exactly one of `CONFIG_PATH` (file — read-only bind mount,
  Docker config or secret) or `CONFIG_JSON` (inline). Both set → startup error.
  The entrypoint defaults `CONFIG_PATH=/config/config.json` when neither is set.
- **CLI in the container**: the runtime image has no devDependencies (no `tsc`),
  so `npm run cli` fails there. The prebuilt CLI is in the image — run it
  directly: `docker exec <container> node dist/cli.js generate-token`
  (no `--` and no build step).
- **Binding**: `HOST` and `PORT` env override the config; the image sets
  `HOST=0.0.0.0` (which also suppresses the non-loopback warning). Publish the
  port only to the reverse proxy (`expose:` or `127.0.0.1:3000:3000`).
- **Read-only container filesystem**: atomic writes live in the target directory
  (no /tmp needed). With `read_only: true`, every root must be a volume, bind
  mount or tmpfs.
- **Healthcheck** uses a tiny Node script (the slim image has no curl). Run with
  `init: true` (or tini) so SIGTERM reaches Node and graceful shutdown works
  (10 s in-flight grace, then connections are closed).
- **Filesystem caveats**: symlinks inside a bind-mounted root that point at host
  paths not mounted into the container dangle and are treated as not found;
  network or virtualized filesystems (NFS, SMB, some Docker Desktop mounts) may
  weaken rename atomicity, fsync or O_NOFOLLOW — the test suite targets Linux
  filesystems.

`compose.example.yaml` shows a full stack; `config.docker.example.json` matches it.

## Releases and container images

Releases are automated with [semantic-release](https://semantic-release.gitbook.io/semantic-release/):

- Commit messages must follow [Conventional Commits](https://www.conventionalcommits.org/):
  `fix:` -> patch, `feat:` -> minor, `feat!:` (or a `BREAKING CHANGE:` footer) ->
  major. `chore:`, `docs:`, `ci:`, `test:` etc. do not trigger a release.
- On every push to `main`, the Release workflow runs semantic-release. When a
  release is due it bumps `package.json`/`package-lock.json`, updates
  `CHANGELOG.md`, pushes a `vX.Y.Z` tag and creates a GitHub Release with
  auto-generated notes (as `github-actions[bot]`).
- Each release also builds a multi-arch image (`linux/amd64`, `linux/arm64`)
  and pushes it to GHCR as `ghcr.io/pantek59/multi-root-file-mcp` with the
  tags `X.Y.Z`, `X.Y`, `X` and `latest`.
- CI runs lint, typecheck, tests and a Docker build smoke test on every push
  and pull request.

Published images can be used without building locally:

```bash
docker run --rm -p 127.0.0.1:3000:3000 -v "$PWD/config.json":/config/config.json:ro ghcr.io/pantek59/multi-root-file-mcp:1
```

## Development

```bash
npm run build      # tsc -> dist/
npm test           # vitest: unit + integration + mandatory security suites
npm run lint       # eslint + prettier check
npm run dev        # build + start
```

Project layout:

```
src/
  index.ts            # bootstrap, Express app, route order, graceful shutdown
  config.ts           # Zod schema, loading, startup validation
  auth.ts             # token hashing, lookup, request context, public keys
  rateLimit.ts
  audit.ts
  safeFs.ts           # ALL filesystem access for user paths
  etag.ts, mime.ts
  errors.ts           # typed errors + MCP/HTTP mapping
  mcp/server.ts       # per-request StreamableHTTP transport, stateless
  mcp/tools/*.ts      # one file per tool
  http/files.ts       # /files endpoint (streamed PUT/GET/HEAD)
  http/publicServe.ts # /<key>/ endpoint (registered last)
  http/serve.ts       # shared streaming/range helper
  cli.ts
test/
  unit/ integration/ security/
```

The security suites (authentication/isolation, traversal, symlinks incl. a
swap-race test, denied globs, limits/integrity incl. the 10 MB round trip,
rate limiting, log hygiene) are part of `npm test` and must pass.

## Known limitations and decisions

- Static Bearer tokens only; MCP clients that require OAuth discovery are not
  supported. No token expiry, revocation or rotation; restart to apply config.
- No search, no file locking beyond atomic writes and etag checks, no resumable
  uploads, no trash/undo, no directory listings on the public server.
- **The public key is a bearer secret in the URL** — it can appear in proxy logs
  and browser history. Accepted for this internal test project.
- **`publicAlias` URLs are guessable on purpose** — anyone who can reach the
  server can try common aliases; the rate limiter throttles misses, but this is
  a deliberate, per-root weakening of the random-key capability model.
- **Subdomain hosting (`hostSuffix`) gives each app a real origin**: uploaded
  JS runs unsandboxed there (that is the point) and can do anything within its
  own origin, including calling `/files` with tokens its SPA stored in
  `localStorage`. Isolation between apps is by origin, nothing stronger.
  The key/alias path surface on the main origin stays sandboxed (no JS).
- Chosen where the spec left room (more restrictive first):
  - Public 404 timing is equalised at the key comparison level ("compare against
    every key"); filesystem access after a valid key cannot be fully equalised.
  - Reads of denied paths give 404; writes refuse with a permission error.
  - A public key that also equals a reserved segment is rejected at startup.
  - `trustProxy: true` trusts exactly one proxy hop (count = 1), not all proxies.
  - `move`/`copy` overwrite decisions use a metadata-only existence lookup.
  - Directory `copy` never merges; the destination must not exist.
  - `move`/`copy` of a symlink acts on its resolved target (the link stays).
  - Recursive listing does not descend into symlinked directories (cycles).
  - Directory creation with `parents: true` verifies each level, but a full
    symlink race between levels cannot be eliminated on plain Node (no `*at()`
    APIs); the final canonicalisation fails closed.
  - MCP `accept` of any content-type with a strict JSON body size limit
    (`mcpMaxFileBytes × 1.4 + 64 KiB`).
  - Range requests: a single range is honoured; multiple ranges make the header
    ignored (full content, per RFC 7233); malformed/unsatisfiable → 416.
  - PUT with a _lying short_ Content-Length: Node caps the body at the declared
    length and the parser rejects the excess, so the connection breaks rather
    than streaming through; the missing-length (chunked) case is aborted
    mid-stream with 413. Both leave no partial file or temp file.
- Possible later additions: upload-URL tool with scoped credentials,
  create-from-URL (needs SSRF protection), hot config reload.
