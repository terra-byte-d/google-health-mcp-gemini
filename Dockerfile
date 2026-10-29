# Remote (HTTP) Google Health MCP server for Cloud Run.
# Build: gcloud run deploy --source .   (or: docker build -t google-health-mcp .)

FROM node:22-bookworm-slim AS build
WORKDIR /app
# Toolchain only used if better-sqlite3 has no prebuilt binary for this platform.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production \
    GOOGLE_HEALTH_MCP_TRANSPORT=remote \
    GOOGLE_HEALTH_MCP_HOST=0.0.0.0 \
    PORT=8080 \
    HOME=/tmp
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY package.json ./
USER node
EXPOSE 8080
CMD ["node", "dist/index.js"]
