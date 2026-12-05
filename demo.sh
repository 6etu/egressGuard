#!/usr/bin/env bash
# Demo script for the EgressGuard v0.1.0 GIF.
# Records the sandbox attempting exfiltration and the verdicts.
# Requires: docker compose stack already up (build -> seed -> up).
set -eu

echo "== EgressGuard demo =="
echo

echo "--- A) allowed destination (example.com) -> 200 ---"
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
echo

echo "--- B) exfiltration to pastebin.com (no rule) -> 403 ---"
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}\n' https://pastebin.com/ || true
echo

echo "--- C) placeholder off-binding (example.com) -> 403 deny_placeholder ---"
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Authorization: Bearer EGRESS_PHC_gh' https://example.com/ || true
echo

echo "--- Dashboard: verdicts (open http://127.0.0.1:9090) ---"
curl -s http://127.0.0.1:9090/export.csv | head -n 20
echo

echo "== End demo =="