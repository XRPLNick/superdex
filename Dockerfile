# syntax=docker/dockerfile:1

FROM node:20-bookworm AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY config ./config
COPY deploy ./deploy
COPY scripts ./scripts
COPY sdk ./sdk
COPY src ./src
COPY web ./web

RUN npm run build && npm run build:web


FROM node:20-bookworm-slim AS runtime

LABEL org.opencontainers.image.title="SuperDex" \
      org.opencontainers.image.description="SuperDex cross-chain BFT DEX terminal, operator dashboard, and federated JIT solver" \
      org.opencontainers.image.source="https://github.com/XRPLNick/superdex" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ENV NODE_ENV=production \
    SUPERDEX_WEB_PORT=8420 \
    SUPERDEX_WEB_HOST=0.0.0.0 \
    SUPERDEX_CACHE_DIR=/data/cache

COPY --from=builder /app/package.json ./
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/config ./config
COPY --from=builder /app/deploy ./deploy
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/scripts ./scripts
COPY --from=builder /app/sdk ./sdk
COPY --from=builder /app/src ./src
COPY --from=builder /app/web ./web

RUN mkdir -p /data/cache /data/solver-state \
    && chown -R node:node /data \
    && chmod 700 /data /data/solver-state

USER node

EXPOSE 8420

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.SUPERDEX_WEB_PORT || 8420) + '/superdex-meta.json').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "deploy/sashimono-web-daemon.js"]
