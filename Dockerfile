# =============================================================================
# Hookanvil — Multi-Stage Production Container (Node 24 Slim, Non-Root UID 10001)
# =============================================================================

# Stage 1: Install full workspace dependencies deterministically
FROM node:24-slim AS deps
WORKDIR /app

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages/shared/package.json packages/shared/package.json
COPY packages/engine/package.json packages/engine/package.json
COPY packages/web/package.json packages/web/package.json

RUN npm ci --no-audit --no-fund

# Stage 2: Build shared -> engine -> web and keep only backend production deps (zero frontend runtime deps)
FROM deps AS builder
WORKDIR /app

COPY packages ./packages

RUN npm run build \
  && rm -rf node_modules \
  && npm ci --omit=dev --workspace=@hookanvil/shared --workspace=@hookanvil/engine --no-audit --no-fund

# Stage 3: Minimal hardened runtime image (/app owned by root:root read-only; /data owned by 10001:10001)
FROM node:24-slim AS runtime
WORKDIR /app

RUN groupadd -g 10001 hookanvil \
  && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin hookanvil \
  && mkdir -p /data \
  && chown 10001:10001 /data

COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/shared/package.json ./packages/shared/package.json
COPY --from=builder /app/packages/shared/dist ./packages/shared/dist
COPY --from=builder /app/packages/engine/package.json ./packages/engine/package.json
COPY --from=builder /app/packages/engine/dist ./packages/engine/dist
COPY --from=builder /app/packages/web/package.json ./packages/web/package.json
COPY --from=builder /app/packages/web/dist ./packages/web/dist

ENV NODE_ENV=production \
    HOOKANVIL_HOST=0.0.0.0 \
    HOOKANVIL_PORT=4040 \
    HOOKANVIL_DB_PATH=/data/hookanvil.db

VOLUME ["/data"]
EXPOSE 4040

USER 10001:10001

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.HOOKANVIL_PORT || '4040') + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

ENTRYPOINT ["node", "packages/engine/dist/cli.js"]
CMD ["serve"]
