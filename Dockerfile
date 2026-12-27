FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS web
WORKDIR /src
COPY frontend/package*.json ./
RUN npm ci --ignore-scripts --no-audit --registry=https://registry.npmjs.org
RUN --network=none npm rebuild --offline
RUN --network=none --mount=type=bind,target=/context test ! -e /context/ci-denied && test ! -e /context/.env && test ! -e /context/data && test ! -e /context/tls && test ! -e /context/secrets
COPY frontend/ .
COPY VERSION /VERSION
ENV NEXT_TELEMETRY_DISABLED=1
ARG GIT_SHA=uncommitted
ARG SOURCE_TREE=unknown
ARG UI_FIXTURE
ARG APP_VERSION
RUN --network=none case "$UI_FIXTURE" in \
    "") test "$APP_VERSION" = "$(cat /VERSION)" ;; \
    -previous) test "$(cat /VERSION)" = 4.0.1-dev && test "$APP_VERSION" = 4.0.1-0 ;; \
    *) exit 1 ;; esac && \
    NEXT_PUBLIC_APP_VERSION=$APP_VERSION NEXT_PUBLIC_BUILD_ID=$SOURCE_TREE$UI_FIXTURE API_URL=s38-ignored-marker npm run build && ! grep -rq s38-ignored-marker out
COPY tests/ci/inventory.cjs ./
RUN --network=none node inventory.cjs > web.required && cd out && sha256sum -c ../web.required > /dev/null
RUN --network=none cd out && find . -type f -exec sha256sum {} + > /src/web.sha256

FROM smallstep/step-cli:0.31.1@sha256:e79867a9ea9053d70db0bd96bea9d652b2f02131b36ff08b4d14ec670ed8075a AS stepcli
FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS compiler
WORKDIR /src
COPY backend/go.mod backend/go.sum ./
RUN GOPROXY=https://proxy.golang.org go mod download
ARG BUILDARCH TARGETARCH
COPY scripts/distribution/cross.lock /cross.lock
RUN if [ "$BUILDARCH:$TARGETARCH" = amd64:arm64 ]; then apt-get update && apt-get --download-only install -y --no-install-recommends gcc-aarch64-linux-gnu=4:12.2.0-3 libc6-dev-arm64-cross=2.36-8cross1 && cd /var/cache/apt/archives && sha256sum *.deb | cmp - /cross.lock; fi
RUN --network=none if [ "$BUILDARCH:$TARGETARCH" = amd64:arm64 ]; then cd /var/cache/apt/archives && sha256sum -c /cross.lock && dpkg -i *.deb; fi
COPY backend/ .
RUN --network=none set -eu; if [ "$BUILDARCH:$TARGETARCH" = amd64:arm64 ]; then export CC=aarch64-linux-gnu-gcc; fi; CGO_ENABLED=1 GOARCH=$TARGETARCH go build -mod=readonly -trimpath -o /rootfs/app/main ./cmd
RUN --network=none install -d -m 0700 -o 1000 -g 1000 /rootfs/app/data /rootfs/app/state
RUN --network=none mkdir -p /rootfs/usr/local/bin && ln -s /app/main /rootfs/usr/local/bin/step-ui
ARG APP_VERSION
ARG GIT_SHA=uncommitted
ARG SOURCE_TREE=unknown
ARG BUILD_DATE=unknown
RUN --network=none mkdir /rootfs/app/build-info && cd /rootfs/app/build-info && echo "$APP_VERSION" > version && echo "$SOURCE_TREE" > tree && echo "$GIT_SHA" > commit && echo "$BUILD_DATE" > build_date

FROM cgr.dev/chainguard/wolfi-base:latest@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS packages
RUN mkdir /cache && apk --cache-dir /cache update && apk --cache-dir /cache cache download openssl

FROM cgr.dev/chainguard/wolfi-base:latest@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc
ARG TARGETARCH
COPY scripts/distribution/$TARGETARCH.lock /runtime.lock
RUN --network=none --mount=type=bind,from=packages,source=/cache,target=/cache,rw cd /cache && sha256sum *.apk | cmp - /runtime.lock && apk --no-network --cache-dir /cache add openssl
RUN --network=none set -eu; awk '/^P:/{p=substr($0,3)} /^V:/{print p,substr($0,3)}' /lib/apk/db/installed > /runtime.packages; sha256sum /usr/bin/openssl /usr/lib/libcrypto.so.4 /usr/lib/libssl.so.4 /usr/lib/libc.so.6 /usr/lib/ld-linux-*.so.* > /runtime.files
COPY --from=compiler /rootfs/ /
COPY --from=stepcli /usr/local/bin/step /usr/local/bin/step
WORKDIR /app
USER 1000:1000
ARG APP_VERSION
ARG GIT_SHA=uncommitted
ARG SOURCE_TREE=unknown
ARG BUILD_DATE=unknown
LABEL org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.title="step-ui" org.opencontainers.image.source="https://github.com/marcin-kruszynski/step-ui" io.step-ui.tree="${SOURCE_TREE}"
ENV OPENSSL_CONF=/etc/ssl/openssl.cnf APP_VERSION=${APP_VERSION} SOURCE_TREE=${SOURCE_TREE} GIT_SHA=${GIT_SHA} BUILD_DATE=${BUILD_DATE} DB_PATH=/app/data/certs.db STEPPATH=/tmp/step HOME=/tmp STEP_UI_WEB=1
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 CMD ["./main", "healthcheck"]
EXPOSE 8080 8443
CMD ["./main"]
COPY --from=web /src/out /app/web
COPY --from=web /src/web.sha256 /app/web.sha256
COPY --from=web /src/web.required /app/web.required
COPY scripts/init-step-ca.sh /app/issuer/bootstrap.sh
COPY scripts/issuer-start.sh /app/issuer/start.sh
COPY scripts/prepare-state.sh /app/issuer/prepare-state.sh
