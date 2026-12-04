# syntax=docker/dockerfile:1
# Demo sandbox: curl + a wrapper that injects the agent token. The image
# contains no secret: the CA is mounted read-only at runtime, the token is an
# identity provisioned by compose.
FROM alpine:3.20

RUN apk add --no-cache curl ca-certificates \
 && mkdir -p /etc/egressguard /home/sandbox \
 && chown 65534:65534 /home/sandbox

COPY egress-curl /usr/local/bin/egress-curl
COPY sandbox-entrypoint.sh /usr/local/bin/sandbox-entrypoint.sh
RUN chmod 0755 /usr/local/bin/egress-curl /usr/local/bin/sandbox-entrypoint.sh

# Plain curl goes through the proxy but without the agent header: the proxy
# fails closed with 403 deny_unknown_agent instead of letting the request
# bypass. Use `egress-curl` for the token.
ENV HTTP_PROXY=http://proxy:8080 \
    HTTPS_PROXY=http://proxy:8080 \
    http_proxy=http://proxy:8080 \
    https_proxy=http://proxy:8080 \
    NO_PROXY=localhost,127.0.0.1,::1 \
    no_proxy=localhost,127.0.0.1,::1 \
    CURL_CA_BUNDLE=/etc/egressguard/ca.pem \
    HOME=/tmp

USER 65534:65534
WORKDIR /home/sandbox
ENTRYPOINT ["/usr/local/bin/sandbox-entrypoint.sh"]
CMD ["sleep", "2147483647"]
