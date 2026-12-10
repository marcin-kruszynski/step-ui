FROM busybox:1.37 AS source
ARG APP_VERSION
ARG GIT_SHA
ARG BUILD_DATE
WORKDIR /src
# Compose builds from the checkout. Direct docker builds can use the service directory.
RUN --mount=type=bind,target=/source \
    mkdir -p /build-info && \
    if [ -f /source/scripts/image-info.sh ]; then \
        sh /source/scripts/image-info.sh && cp -a /source/frontend/. .; \
    else \
        cp -a /source/. . && \
        echo "${APP_VERSION:-standalone}" > /build-info/version && \
        echo "${GIT_SHA:-source archive}" > /build-info/commit && \
        date -u +%Y-%m-%dT%H:%M:%SZ > /build-info/build_date; \
    fi

FROM node:24-alpine AS base

# Install dependencies only when needed
FROM base AS deps
RUN apk add --no-cache libc6-compat
WORKDIR /app

# Install dependencies based on the preferred package manager
COPY --from=source /src/package.json /src/package-lock.json ./
RUN npm ci

# Rebuild the source code only when needed
FROM base AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY --from=source /src/ .

# Build the application

ENV NEXT_TELEMETRY_DISABLED=1
RUN --mount=type=bind,from=source,source=/build-info,target=/build-info NEXT_PUBLIC_APP_VERSION="$(cat /build-info/version)" npm run build

# Ensure public directory exists
RUN mkdir -p public

# Production image, copy all the files and run next
FROM base AS runner
WORKDIR /app

ENV NODE_ENV=production

RUN addgroup --system --gid 1001 nodejs
RUN adduser --system --uid 1001 nextjs

COPY --from=builder /app/public ./public

# Set the correct permission for prerender cache
RUN mkdir .next
RUN chown nextjs:nodejs .next

# Automatically leverage output traces to reduce image size
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs

COPY --from=source /build-info /app/build-info
ARG APP_VERSION
ARG GIT_SHA
ARG BUILD_DATE
LABEL org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.title="step-ui-frontend"
ENV APP_VERSION=${APP_VERSION} GIT_SHA=${GIT_SHA} BUILD_DATE=${BUILD_DATE}
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/system-info').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
EXPOSE 3000

ENV PORT=3000
ENV HOSTNAME=0.0.0.0

CMD ["node", "server.js"]
