#!/bin/sh
# Generate the throwaway self-signed admin TLS pair for the demo stack.
set -eu
cd "$(dirname "$0")"
openssl req -x509 -newkey rsa:2048 -keyout admin.key -out admin.pem \
  -days 3650 -nodes -subj "/CN=egressguard-admin-demo" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:172.30.99.10"
# The proxy runs as uid 65532 in the demo stack; the bind mount preserves
# host ownership, so the key must be readable by that uid. Group-read
# (0640) with the file's group is the tightest mode that works here;
# the key is a throwaway demo credential, never committed (gitignored).
chmod 0640 admin.key
echo "wrote admin.pem / admin.key (demo only, never commit admin.key)"
