# Security Policy

## Reporting a vulnerability

EgressGuard is a security tool and has **not** been audited by a third party.
If you find a vulnerability, please report it privately — do not open a public
issue.

- **Preferred:** use GitHub's private vulnerability reporting:
  https://github.com/6etu/egressGuard/security/advisories/new
- **Fallback:** contact the maintainer via the channels listed on the GitHub
  profile (https://github.com/6etu) — Discord or https://pinguin.ovh.

Please include:
- a description of the issue and its impact,
- steps to reproduce (config, policy, and a minimal request),
- the EgressGuard version / commit.

## Scope

In scope: policy bypass, SSRF guard bypass, credential-broker substitution or
leak, admin guard bypass, fail-closed regressions.

Out of scope (known, deliberate limitations — see README "Deliberate
limitations"): no response-body DLP, no response redaction, spoofable sandbox
token (mTLS per sandbox is on the backlog), in-memory audit, single-node.

## Response

The maintainer aims to acknowledge reports within a few days. Fixes are
released as a new tag with CI-built binaries.