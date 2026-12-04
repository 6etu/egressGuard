# syntax=docker/dockerfile:1

FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/egressguard ./cmd/egressguard
RUN mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build --chown=65532:65532 /out/egressguard /egressguard
# The CA is generated at boot: the nonroot user needs a writable data dir.
COPY --from=build --chown=65532:65532 /out/data /data
EXPOSE 8080 9090
ENTRYPOINT ["/egressguard"]