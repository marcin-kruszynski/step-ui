FROM smallstep/step-cli:0.31.0 AS stepcli

FROM golang:1.27.5-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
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
EXPOSE 8080
CMD ["./main"]
