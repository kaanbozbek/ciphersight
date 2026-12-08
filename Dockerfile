# syntax=docker/dockerfile:1
# CipherSight container: static Go binary with embedded UI, git for read-only plumbing, non-root, read-only rootfs.

FROM node:26-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=0.1.0-dev
RUN go build -ldflags "-s -w -X github.com/kaanbozbek/ciphersight/internal/app.Version=${VERSION}" -o /out/ciphersight ./cmd/ciphersight

FROM alpine:3.24
# git is used only in plumbing mode (ls-tree, cat-file, log, diff-tree); hooks, filters and fsmonitor are disabled by CipherSight.
RUN apk add --no-cache git ca-certificates tzdata \
 && addgroup -S -g 65532 ciphersight && adduser -S -D -H -u 65532 -G ciphersight ciphersight \
 && mkdir -p /data /repos && chown 65532:65532 /data
COPY --from=build /out/ciphersight /usr/local/bin/ciphersight
COPY LICENSE NOTICE /usr/share/doc/ciphersight/
USER 65532:65532
ENV HOME=/tmp \
    CIPHERSIGHT_DATA_DIR=/data \
    CIPHERSIGHT_WORKSPACE_ROOTS=/repos \
    CIPHERSIGHT_ADDR=0.0.0.0:8080
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD wget -q -O /dev/null --header "Host: localhost" http://127.0.0.1:8080/healthz || exit 1
ENTRYPOINT ["ciphersight"]
CMD ["serve"]
