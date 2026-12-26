FROM smallstep/step-cli:0.31.1@sha256:e79867a9ea9053d70db0bd96bea9d652b2f02131b36ff08b4d14ec670ed8075a AS stepcli
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS server
WORKDIR /src
COPY backend/go.* ./
RUN GOPROXY=https://proxy.golang.org go mod download
COPY backend/ .
ENV CGO_ENABLED=1 GOPROXY=off
COPY --from=stepcli /usr/local/bin/step /usr/local/bin/step
COPY tests/ci/server /checks/server
CMD ["sh", "/checks/server"]

FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS panel
WORKDIR /src
COPY frontend/package*.json ./
RUN npm ci --ignore-scripts --no-audit --registry=https://registry.npmjs.org
COPY frontend/ .
COPY docs/ /docs/
ENV NEXT_TELEMETRY_DISABLED=1
CMD node --test --test-reporter=tap tests/*.test.mjs && npm run lint && ./node_modules/.bin/tsc --noEmit --incremental false && npm run build

FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS lint
ADD --checksum=sha256:f4c76b71db5755a713e6055cbb0857ed07e103e028bda117817660ebadb4386f https://github.com/rhysd/actionlint/releases/download/v1.7.10/actionlint_1.7.10_linux_amd64.tar.gz /lint.tar.gz
RUN --network=none tar -C /usr/local/bin -xf /lint.tar.gz actionlint
WORKDIR /src
COPY .github/workflows/ .github/workflows/
CMD actionlint .github/workflows/*.yml

FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439 AS cli
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS config
COPY --from=cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
WORKDIR /src
COPY setup.sh setup.bat example.env docker-compose*.yml compose.trial.yml compose.external.yml \
    compose.existing.yml compose.existing.https.yml compose.bundled-existing.yml compose.bundled-existing.https.yml ./
COPY VERSION ./
COPY docs/ docs/
COPY scripts/ scripts/
COPY tests/test_*.py tests/
COPY tests/ci/suites.py .
CMD ["python", "suites.py", "compose"]

FROM config AS installers
CMD ["python", "suites.py", "launcher", "wizard", "transfer", "preflight", "release"]

FROM mcr.microsoft.com/playwright:v1.58.2-noble@sha256:6446946a1d9fd62d9ae501312a2d76a43ee688542b21622056a372959b65d63d AS browser
WORKDIR /lab
ADD https://registry.npmjs.org/playwright-core/-/playwright-core-1.58.2.tgz /pw.tgz
RUN --network=none test "$(openssl dgst -sha512 -binary /pw.tgz | openssl base64 -A)" = "yZkEtftgwS8CsfYo7nm0KE8jsvm6i/PTgVtB8DL726wNf6H2IMsDuxCpJj59KDaxCtSnrWan2AeDqM7JBaultg==" && mkdir -p node_modules/playwright-core && tar -C node_modules/playwright-core --strip-components=1 -xf /pw.tgz && command -v python3 && ln -s "$(node -p "require('playwright-core').chromium.executablePath()")" /usr/bin/chromium && test -x /usr/bin/chromium
ADD --checksum=sha256:d8d6093edcf2206edeee40eaddd90a54bacc84cde4d8cc9c4fb50bd7aa12cf0d https://archive.ubuntu.com/ubuntu/pool/main/n/nss/libnss3-tools_3.98-1build1_amd64.deb /nss.deb
RUN --network=none dpkg-deb -x /nss.deb /tools && test -x /tools/usr/bin/certutil
