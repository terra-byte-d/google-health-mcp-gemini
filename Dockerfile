# Remote (HTTP) Google Health MCP server for Google Cloud Run (distroless, no native addons).
# Build: docker build -t google-health-mcp-gemini:local .

FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build \
    && npm prune --omit=dev --ignore-scripts \
    && rm -rf node_modules/better-sqlite3 node_modules/bindings node_modules/file-uri-to-path node_modules/prebuild-install

FROM gcr.io/distroless/nodejs22-debian12:nonroot
WORKDIR /app
ENV NODE_ENV=production \
    GOOGLE_HEALTH_MCP_TRANSPORT=remote \
    GOOGLE_HEALTH_MCP_HOST=0.0.0.0 \
    PORT=8080 \
    HOME=/tmp
COPY --from=build --chown=nonroot:nonroot /app/node_modules ./node_modules
COPY --from=build --chown=nonroot:nonroot /app/dist ./dist
COPY --from=build --chown=nonroot:nonroot /app/package.json ./package.json
USER nonroot
EXPOSE 8080
CMD ["dist/index.js"]
