# syntax=docker/dockerfile:1

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/egressguard ./cmd/egressguard
# .keep makes Docker populate the named volumes with this directory's ownership
# (65532) instead of leaving the volume root owned by root.
RUN mkdir -p /out/data /out/ca && touch /out/data/.keep /out/ca/.keep

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build --chown=65532:65532 /out/egressguard /egressguard
# The CA is generated at boot: the nonroot user needs a writable data dir.
COPY --from=build --chown=65532:65532 /out/data /data
# Separate volume for the CA: the public cert is 0644 so a lower-privileged
# sandbox uid can read it; the private key stays 0600 and is proxy-only.
COPY --from=build --chown=65532:65532 --chmod=0755 /out/ca /ca
EXPOSE 8080 9090
ENTRYPOINT ["/egressguard"]