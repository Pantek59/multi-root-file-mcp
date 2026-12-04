# Build stage: install everything (dev deps needed for tsc) and compile.
FROM node:20-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
RUN npm run build

# Production dependencies only.
FROM node:20-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Runtime: node:20-slim, multi-stage, production dependencies only.
FROM node:20-slim AS runtime
ENV NODE_ENV=production \
    HOST=0.0.0.0

# Non-root user UID/GID 10001 (configurable via build args).
ARG APP_UID=10001
ARG APP_GID=10001
RUN groupadd --gid "$APP_GID" app \
    && useradd --uid "$APP_UID" --gid "$APP_GID" --no-create-home --shell /usr/sbin/nologin app \
    && mkdir -p /app /data /config \
    && chown -R "$APP_UID:$APP_GID" /app /data

WORKDIR /app
COPY --from=deps --chown="$APP_UID:$APP_GID" /app/node_modules ./node_modules
COPY --from=build --chown="$APP_UID:$APP_GID" /app/dist ./dist
COPY --chown="$APP_UID:$APP_GID" package.json ./
COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# /data: bind-mount target for roots. Pre-created and owned by the app user so
# createMissingRoots can mkdir -p inside it. With read_only: true every root
# must come from a volume, bind mount or tmpfs (see README).
EXPOSE 3000

# The slim image has no curl/wget; use a small Node script for the healthcheck.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["node", "-e", "fetch(`http://127.0.0.1:${process.env.PORT || 3000}/health`).then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

USER 10001:10001

# Config delivery: CONFIG_PATH or CONFIG_JSON (exactly one). When neither is
# set the entrypoint defaults CONFIG_PATH to /config/config.json.
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["node", "dist/index.js"]
