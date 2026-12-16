# syntax=docker/dockerfile:1

# Base image pinned by digest (Node 24.24.0), so a rebuild cannot pull a different image.
# ---- deps: production dependencies only ----
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

# ---- runtime ----
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
ENV NODE_ENV=production \
    PORT=3000 \
    AUDIT_LOG_PATH=/app/data/audit-log.json
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
COPY src ./src
COPY scripts/decrypt-audit.ts ./scripts/

# Run as the unprivileged `node` user. Only the audit data dir is writable.
RUN mkdir -p /app/data && chown node:node /app/data && chmod 700 /app/data
USER node
VOLUME ["/app/data"]

EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# Node 24 runs TypeScript directly (type stripping), so there is no build step.
CMD ["node", "src/server.ts"]
