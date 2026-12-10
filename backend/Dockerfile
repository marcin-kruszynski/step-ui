FROM busybox:1.37 AS source
ARG APP_VERSION
ARG GIT_SHA
ARG BUILD_DATE
WORKDIR /src
# Compose builds from the checkout. Direct docker builds can use the service directory.
RUN --mount=type=bind,target=/source \
    mkdir -p /build-info && \
    if [ -f /source/scripts/image-info.sh ]; then \
        sh /source/scripts/image-info.sh && cp -a /source/backend/. .; \
    else \
        cp -a /source/. . && \
        echo "${APP_VERSION:-standalone}" > /build-info/version && \
        echo "${GIT_SHA:-source archive}" > /build-info/commit && \
        date -u +%Y-%m-%dT%H:%M:%SZ > /build-info/build_date; \
    fi

FROM smallstep/step-cli:0.31.0@sha256:107e8497646c0e7c06cc5b6fd6fa13b5d2001909df6d7da3706b8541ed42bddf AS stepcli

FROM golang:1.27.5-bookworm AS builder
WORKDIR /src
COPY --from=source /src/go.mod /src/go.sum ./
RUN go mod download
COPY --from=source /src/ .
RUN --mount=type=cache,target=/root/.cache/go-build CGO_ENABLED=1 go build -mod=readonly -trimpath -o /out/main ./cmd


FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home appuser \
    && install -d -o appuser -g appuser /app/data
COPY --from=stepcli /usr/local/bin/step /usr/local/bin/step
WORKDIR /app
COPY --from=builder /out/main ./main
USER appuser
COPY --from=source /build-info /app/build-info
ARG APP_VERSION
ARG GIT_SHA
ARG BUILD_DATE
LABEL org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${GIT_SHA}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.title="step-ui-backend"
ENV APP_VERSION=${APP_VERSION} GIT_SHA=${GIT_SHA} BUILD_DATE=${BUILD_DATE}
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["./main", "healthcheck"]
EXPOSE 8080
CMD ["./main"]
