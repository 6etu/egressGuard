#!/bin/sh
# Generate the throwaway self-signed admin TLS pair for the demo stack.
set -eu
cd "$(dirname "$0")"
openssl req -x509 -newkey rsa:2048 -keyout admin.key -out admin.pem \
  -days 3650 -nodes -subj "/CN=egressguard-admin-demo" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:172.30.99.10"
chmod 0644 admin.key
# NOTE: 0644 (not 0640) — the nagging detail everyone trips on: the
# demo bind-mount preserves the HOST file's uid/gid (the CI runner's),
# so neither owner-read nor group-read can ever match the proxy's
# uid 65532. World-readable is the only mode that works through this
# mount; acceptable ONLY because this key is a throwaway, gitignored,
# lab-only credential guarding a loopback-published demo listener.
# Production: never bind-mount a readable key; use a secrets store.
echo "wrote admin.pem / admin.key (demo only, never commit admin.key)"
