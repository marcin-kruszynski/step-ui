# The released 0.30.2 server predates ML-DSA. Keep the upstream source immutable.
FROM golang:1.27.5-bookworm AS builder
WORKDIR /src
ADD --checksum=sha256:ebdaddf237a9250df5ccfe34724352e52db7335bd2b1c21dcfde9cf866eebf0b https://codeload.github.com/smallstep/certificates/tar.gz/a4f00d0ba02bd40d05218b1a090c2711fb7eeab3 /tmp/certificates.tar.gz
RUN tar -xzf /tmp/certificates.tar.gz --strip-components=1
# step-ca generates its own HTTPS key with keyutil.GenerateDefaultKey on every launch.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w -X main.Version=dev-a4f00d0ba02b -X go.step.sm/crypto/keyutil.DefaultKeyCurve=P-384" -o /out/step-ca ./cmd/step-ca

FROM smallstep/step-cli:0.31.0@sha256:107e8497646c0e7c06cc5b6fd6fa13b5d2001909df6d7da3706b8541ed42bddf AS cli
FROM smallstep/step-ca:0.30.2@sha256:a2b17872915c193259b75a5474c398326f41bd199f0842093e52cf4182bc8270 AS bootstrap
COPY --from=cli /usr/local/bin/step /usr/local/bin/step

FROM bootstrap
COPY --from=builder /out/step-ca /usr/local/bin/step-ca
