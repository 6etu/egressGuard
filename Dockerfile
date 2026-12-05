# syntax=docker/dockerfile:1

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/egressguard ./cmd/egressguard
# .keep makes Docker populate the named volumes with this directory's ownership
# (65532) instead of leaving the volume root owned by root: an empty image
# directory does not transfer ownership, a non-empty one does. Every per-agent
# cert dir and the audit dir need a .keep for the nonroot proxy to write to them.
RUN mkdir -p /out/data /out/ca /out/certs/demo-agent /out/certs/other-agent /out/audit \
 && touch /out/data/.keep /out/ca/.keep \
           /out/certs/demo-agent/.keep /out/certs/other-agent/.keep /out/audit/.keep

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build --chown=65532:65532 /out/egressguard /egressguard
# The CA is generated at boot: the nonroot user needs a writable data dir.
COPY --from=build --chown=65532:65532 /out/data /data
# Separate volume for the CA: the public cert is 0644 so a lower-privileged
# sandbox uid can read it; the private key stays 0600 and is proxy-only.
COPY --from=build --chown=65532:65532 --chmod=0755 /out/ca /ca
# Per-agent client-certificate volumes (one named volume per agent in Compose).
# Pre-creating them with proxy ownership lets the nonroot proxy populate each
# named volume; the agent's sandbox mounts its own volume read-only.
COPY --from=build --chown=65532:65532 /out/certs /certs
# Proxy-only volume for the persistent JSONL audit log; never mounted in a sandbox.
COPY --from=build --chown=65532:65532 /out/audit /audit
EXPOSE 8080 9090
ENTRYPOINT ["/egressguard"]