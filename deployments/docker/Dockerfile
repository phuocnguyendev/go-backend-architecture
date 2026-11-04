# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Build stage
# ---------------------------------------------------------------------------
FROM golang:1.26-alpine AS builder

# git is needed by `go build` for VCS stamping; ca-certificates is copied into
# the final image so the binary can make outbound TLS connections.
RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /src

# Copy the module files alone first. This layer is cached as long as
# dependencies do not change, so an ordinary source edit does not re-download
# the whole module graph.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=none

# CGO_ENABLED=0 produces a static binary that runs on a distroless/scratch
# base. -trimpath strips local filesystem paths from the binary, which is both
# a reproducibility and a mild information-disclosure concern.
# -s -w drop the symbol and DWARF tables, roughly halving binary size.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux go build \
      -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/api ./cmd/api && \
    CGO_ENABLED=0 GOOS=linux go build \
      -trimpath -ldflags="-s -w" \
      -o /out/migrate ./cmd/migrate

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
# distroless/static holds no shell, no package manager and no libc. An attacker
# who achieves RCE finds nothing to pivot with, and the image has almost no CVE
# surface to patch.
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
# All four binaries in one image, selected by ENTRYPOINT override.
#
# One image rather than four: they share every dependency, so four images would
# be four near-identical layers to build, scan and push. It also removes a
# whole class of incident — the API and the worker can never be running
# different builds of the same code, because there is only one build.
COPY --from=builder /out/api /app/api
COPY --from=builder /out/worker /app/worker
COPY --from=builder /out/migrate /app/migrate
COPY --from=builder /out/seed /app/seed
COPY migrations /app/migrations

# The nonroot tag already sets UID 65532; stating it makes the intent explicit
# and survives a base-image change.
USER 65532:65532
WORKDIR /app

EXPOSE 8080 9090

# The default entrypoint is the API. The worker runs the same image with
#   command: ["/app/worker"]
# and the migration job with ["/app/migrate", "up"].
#
# No HEALTHCHECK instruction: in Kubernetes the kubelet owns liveness and
# readiness via /livez and /readyz. A Docker-level healthcheck would duplicate
# it, and distroless has no shell or curl to run one with anyway.

ENTRYPOINT ["/app/api"]
