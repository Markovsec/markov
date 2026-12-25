# syntax=docker/dockerfile:1.7

# --- Stage 1: Needed Multi-Arch Static Build ---
#FROM --platform=$BUILDPLATFORM golang:1.23-alpine AS builder

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=v0.2.0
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

# Prepare audit log (0700) and config (0755) directories for distroless nonroot (65532)
RUN mkdir -p /out/audit /out/etc/markov && \
    chmod 0700 /out/audit && \
    chmod 0755 /out/etc/markov && \
    chown -R 65532:65532 /out/audit /out/etc/markov

# --- Stage 2: Minimal Distroless Runtime (~12 MB) ---
FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=v0.2.0
ARG COMMIT=unknown
ARG BUILD_DATE=unknown

LABEL org.opencontainers.image.title="Markov Risk & Anomaly Detection Sidecar" \
      org.opencontainers.image.description="Sub-millisecond, zero-PII risk evaluation and compliance audit sidecar" \
      org.opencontainers.image.source="https://github.com/Markovsec/markov" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_DATE}"

WORKDIR /app

COPY --from=builder --chown=65532:65532 /out/markov /app/markov
COPY --from=builder --chown=65532:65532 /out/audit /var/log/markov
COPY --from=builder --chown=65532:65532 /out/etc/markov /etc/markov

# Safe runtime defaults (override via docker-compose / Kubernetes env)
ENV MARKOV_ADDR=":8080" \
    MARKOV_MODE="shadow" \
    MARKOV_CONFIG_PATH="/etc/markov/markov.yaml" \
    MARKOV_AUDIT_PATH="/var/log/markov/audit.jsonl" \
    GOMEMLIMIT="200MiB"

EXPOSE 8080

USER 65532:65532
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/app/markov", "healthcheck", "-url", "http://127.0.0.1:8080/readyz"]

ENTRYPOINT ["/app/markov"]