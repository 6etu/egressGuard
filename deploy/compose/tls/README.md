# Throwaway demo TLS for the admin listener

`admin.pem` / `admin.key` are generated **locally** (never committed) so the
demo stack can satisfy the boot posture: a non-loopback `admin_addr` refuses
to start without TLS (`EGRESS_ADMIN_TLS_CERT`/`EGRESS_ADMIN_TLS_KEY`).
The pair is mounted read-only into the proxy container only.

Regenerate (or let CI do it for you):

    ./deploy/compose/tls/gencert.sh

Self-signed, `CN=egressguard-admin-demo`, SANs: localhost, 127.0.0.1,
172.30.99.10, valid 10 years. Demo use only — production must terminate TLS
with a real certificate.
