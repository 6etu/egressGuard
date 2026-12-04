# syntax=docker/dockerfile:1
# Single-network TCP forwarder for the admin listener. It is the only service
# on the `admin` network that publishes a host port, so Docker's port DNAT
# always targets this container (not the multi-network proxy).
FROM alpine:3.20

RUN apk add --no-cache socat

USER 65534:65534
ENTRYPOINT ["socat"]
