# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Pinned by digest (Docker Hub registry HEAD …/library/dockerfile/manifests/1,
# docker-content-digest at hardening time; Dependabot keeps it fresh).
# golang:1.27 — digest verified via registry-1.docker.io HEAD manifests/1.27.5
# (identical digest: 1.27 currently points at the 1.27.5 image; go.mod requires >= 1.27.5).
FROM golang:1.27@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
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

# distroless static-debian12:nonroot — digest verified via gcr.io HEAD
# /v2/distroless/static-debian12/manifests/nonroot (docker-content-digest).
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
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
# Explicit nonroot user (distroless :nonroot already defaults to 65532, but
# never rely on a tag's implicit default — scanners and seccomp/cap-drop
# assumptions must see it in the image config).
USER 65532:65532
ENTRYPOINT ["/egressguard"]