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

echo "--- B) exfiltration to pastebin.com (no rule) -> CONNECT refused ---"
# A refused CONNECT makes curl exit non-zero; the 403 is on stderr:
#   curl: (56) CONNECT tunnel failed, response 403
docker compose exec -T sandbox egress-curl -sS -o /dev/null https://pastebin.com/ || true
echo

echo "--- C) placeholder off-binding (example.com) -> 403 deny_placeholder ---"
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Authorization: Bearer EGRESS_PHC_gh' https://example.com/ || true
echo

echo "--- D) placeholder to the bound host (api.github.com) -> secret substituted, 401 ---"
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Authorization: Bearer EGRESS_PHC_gh' https://api.github.com/ || true
echo

echo "--- Proof of substitution: CSV rows with binding=gh ---"
curl -s http://127.0.0.1:9090/export.csv | awk -F, 'NR==1 || $12=="gh"'
echo

echo "--- Dashboard: open http://127.0.0.1:9090 in a browser ---"
echo "    (burst_limit: 2 in the demo config -> a burst alert appears)"
echo

echo "== End demo =="