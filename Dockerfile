# syntax=docker/dockerfile:1

# Pinned by digest so every build uses the exact same base image.
# Update it on purpose: docker buildx imagetools inspect node:24-alpine
ARG NODE_IMAGE=node:24-alpine@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54

# ---- base: Node + pnpm (version from package.json "packageManager") ----
FROM ${NODE_IMAGE} AS base
RUN corepack enable
WORKDIR /app
COPY package.json pnpm-lock.yaml ./

# ---- build: all dependencies, compile TypeScript ----
FROM base AS build
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN pnpm build

# ---- prod-deps: runtime dependencies only ----
FROM base AS prod-deps
RUN --mount=type=cache,id=pnpm-store,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile --prod

# ---- runtime: compiled JS + production node_modules, no package manager ----
FROM ${NODE_IMAGE} AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    PORT=8080 \
    AUDIT_LOG_PATH=/app/data/audit-log.jsonl

# The app never needs a package manager at runtime. Removing npm, corepack and
# yarn shrinks the image and drops their bundled dependencies, which image
# scanners otherwise flag.
RUN rm -rf /usr/local/lib/node_modules /opt/yarn-* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    /usr/local/bin/yarn /usr/local/bin/yarnpkg \
    # The only writable path: the audit log. A volume mounted here inherits
    # this owner, so the unprivileged user can write it.
    && mkdir -p /app/data && chown node:node /app/data && chmod 700 /app/data

# Code stays owned by root: the app user can read but not modify it.
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./

# The official image ships an unprivileged "node" user (uid 1000).
USER node
EXPOSE 8080
VOLUME ["/app/data"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8080/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "dist/server.js"]
