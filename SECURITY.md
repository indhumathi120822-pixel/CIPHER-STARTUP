# Security Policy

MOX is designed as an air-gapped, on-premise security product. We take the confidentiality, integrity, and supply-chain safety of MOX seriously.

## Air-Gap & Zero-Outbound Guarantee

- MOX operates fully offline after dependency installation or container image loading.
- An in-process network guard (`mox/netguard.py`) wraps socket connections and tracks loopback vs. external outbound activity, exposed at `/api/netstat` and `/api/health`.
- Outbound network connections occur **only** when an authorized operator explicitly invokes:
  - A live TLS probe against a non-private target with explicit probe authorization, or
  - A remote Git clone (`https://`, `http://`, `ssh://`, `git@host:repo`) with explicit authorization (`file://`, `ext::`, and `git::` schemes are rejected).

## Data Retention & Private Key Handling

- **Zero external data transmission:** Scan results, source snippets, CBOM exports, and reports stay inside the operator-controlled `MOX_DATA` volume (`data/mox.db`).
- **Private keys are never persisted:** PKCS#8/PEM/PKCS#12 private keys encountered during scanning are parsed solely in memory to extract public metadata and SPKI SHA-256 fingerprints.
- **Attestation leak prevention:** Before persisting or exporting signed attestations, MOX enforces regex-based leak checks blocking file paths, IPv4 addresses, and hostnames.

## Authentication, Sessions & Cryptography

- **Password hashing:** Argon2id (`argon2-cffi`) with dummy verification on unknown usernames to reduce timing side channels.
- **Session management:** HttpOnly, `SameSite=Strict` JWT cookies (`HS256`) signed with a CSPRNG secret (`MOX_SECRET` or auto-generated `0600` key file). Logout persists the token `jti` in SQLite `revoked_tokens`.
- **Brute-force protection:** Per-IP + username login rate limiting.
- **RBAC:** Enforced server-side on every API route (`admin`, `analyst`, `viewer`).
- **Attestation signing:** Local Ed25519 operator key stored with `0600` permissions in `MOX_DATA/keys/operator.ed25519`.
- **Deployment hardening:** Containers run non-root with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`. Always set `MOX_COOKIE_SECURE=1` and a 32+ character `MOX_SECRET` behind HTTPS in production.

## Supported Versions

Security fixes are maintained on the latest `main` branch and tagged release containers.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately via **GitHub Security Advisories** (Repository → Security → Report a vulnerability) or direct maintainer contact, including:
1. Affected commit or container tag.
2. Steps to reproduce or minimal proof of concept.
3. Expected impact (authentication, RBAC, SSRF, archive extraction, data exposure, or supply chain).

We acknowledge reports within 72 hours and coordinate remediation and disclosure responsibly.