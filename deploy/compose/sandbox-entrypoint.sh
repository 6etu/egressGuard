#!/bin/sh
# Wait for the proxy to accept connections and for the CA to be published in
# the shared volume, then run the container command. Fail closed with a clear
# error instead of starting a sandbox that cannot reach its only route out.
set -eu

# curl exits 0 for any HTTP response, including the proxy's 400
# deny_cleartext. This loop therefore proves only that proxy:8080 accepts a TCP
# connection; the CA check below is what gates actual startup.
i=0
until curl -s -o /dev/null --max-time 1 --proxy http://proxy:8080 \
    http://proxy:8080/ 2>/dev/null; do
  i=$((i + 1))
  if [ "$i" -gt 150 ]; then
    echo "sandbox: proxy:8080 is not reachable" >&2
    exit 1
  fi
  sleep 0.2
done

i=0
until [ -r /etc/egressguard/ca.pem ]; do
  i=$((i + 1))
  if [ "$i" -gt 150 ]; then
    echo "sandbox: /etc/egressguard/ca.pem is not readable" >&2
    exit 1
  fi
  sleep 0.2
done

exec "$@"
