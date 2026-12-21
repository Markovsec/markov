# syntax=docker/dockerfile:1.7

# --- Stage 1: Hardened Multi-Arch Static Build ---
FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=v0.1.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

WORKDIR /src

# Cache and verify module dependencies separately from source changes
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify

COPY . .

# Build a strictly static, reproducible, stripped Linux binary
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath \
      -tags "netgo,osusergo" \
      -ldflags="-s -w -buildid=" \
      -o /out/markov ./cmd/markov && \
    chmod 0555 /out/markov

# Prepare the CBN audit log directory with strict 0700 ownership for distroless nonroot (65532)
RUN mkdir -p /out/audit && chmod 0700 /out/audit && chown 65532:65532 /out/audit

# --- Stage 2: Minimal Distroless Runtime (~12 MB) ---
FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=v0.1.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="Markov Fraud Detection Sidecar" \
      org.opencontainers.image.description="Sub-millisecond, zero-PII fraud detection engine for Nigerian fintechs" \
      org.opencontainers.image.source="https://github.com/Markovsec/markov" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"

WORKDIR /app

COPY --from=builder --chown=65532:65532 /out/markov /app/markov
COPY --from=builder --chown=65532:65532 /out/audit /var/log/markov

# Safe runtime defaults (override via docker-compose / Kubernetes env)
ENV MARKOV_ADDR=":8080" \
    MARKOV_MODE="shadow" \
    GOMEMLIMIT="200MiB"

EXPOSE 8080

USER nonroot:nonroot
STOPSIGNAL SIGTERM

ENTRYPOINT ["/app/markov"]