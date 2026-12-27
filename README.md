# MOX

### Air-Gapped Post-Quantum Cryptography (PQC) Discovery, CBOM & Migration Platform

> **Find every quantum-vulnerable cryptographic asset inside your network, prioritize what breaks first, generate a schema-validated CycloneDX 1.6 CBOM, prove every fix, and export zero-leak signed attestations — without a single byte leaving your infrastructure.**

![Deployment](https://img.shields.io/badge/Deployment-Air--Gapped%20On--Prem-0f766e)
![Standard](https://img.shields.io/badge/CBOM-CycloneDX%201.6-1d4ed8)
![PQC Coverage](https://img.shields.io/badge/NIST%20Mappings-71%20Algorithms%20%7C%2013%20Protocols-334155)
![Runtime](https://img.shields.io/badge/Runtime-Non--Root%20Read--Only%20Docker-0f172a)
![License](https://img.shields.io/badge/License-Evaluation%20%2F%20Commercial-475569)

---

## The Problem: Harvest Now, Decrypt Later (HNDL)

Adversaries do not need a cryptographically relevant quantum computer (CRQC) today to break your sensitive data. Encrypted traffic, archives, databases, and signed artifacts captured **now** can be stored and decrypted once quantum hardware matures.

For **BFSI, telecom, defense, healthcare, energy, and government operators** protecting data with 7–25+ year confidentiality lifetimes, classical public-key cryptography (RSA, ECDSA, ECDH, DSA, DH) is already on a countdown. Yet migrating requires answering a foundational question most organizations still cannot answer:

> **Where is every key, certificate, cipher suite, library, binary, and hardcoded algorithm across our estate?**

**Why cloud SaaS scanners are non-starters:** Regulated organizations cannot upload proprietary source code, internal PKI certificates, container images, or network topology to third-party cloud platforms. Security teams need a **sovereign, self-hosted, verifiable air-gapped engine** that runs inside the perimeter.

---

## Why MOX Wins

| Capability | Traditional SCA / SAST | Cloud-Only PQC Scanners | **MOX (On-Premise)** |
| :--- | :---: | :---: | :---: |
| **Air-gapped offline execution (0 outbound calls)** | Partial | No | **Yes — built-in `netguard` proof** |
| **7-plane discovery (Code, Deps, Configs, Certs, Binaries, Containers, Live TLS)** | Code + Deps only | Often TLS/external only | **Yes — unified correlation** |
| **PKCS#12 / PEM / DER parsing with SPKI SHA-256 deduplication** | No | Rare | **Yes — private keys memory-only** |
| **CycloneDX 1.6 CBOM export & schema validation** | SBOM only | Varies | **Yes — 71/71 mapped** |
| **Mosca / HNDL risk scoring & deterministic verdicts** | Generic CVSS | Basic labels | **Yes — MIGRATE / CONTAIN / ACCEPT** |
| **Previewable remediation diffs + automatic re-scan verification** | Alerts only | Alerts only | **Yes — diff, backup, audit, re-scan** |
| **Zero-leak signed sector attestations (counts + Merkle root only)** | No | SaaS-hosted | **Yes — Ed25519 + leak guard** |
| **Enterprise RBAC, JWT revocation & audit log** | Varies | Cloud-bound | **Yes — self-hosted SQLite (WAL)** |

---

## End-to-End Architecture & Operational Lifecycle

MOX runs a 5-stage operational workflow inside a single hardened on-premise container or bare-metal host:

**`1. Discover` → `2. Score (Mosca / HNDL)` → `3. Export CBOM` → `4. Remediate & Verify` → `5. Attest (Zero-Leak)`**

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                   Air-Gapped On-Premise Host / LAN                      │
│                                                                         │
│  ┌────────────────────────┐         ┌───────────────────────────────┐   │
│  │   React / Vite Web UI  │◄───────►│   FastAPI Engine (non-root)   │   │
│  │   RBAC · Diff · CBOM   │ HttpOnly│   Argon2id · JWT Revocation   │   │
│  │   Reports · Audit Log  │  Cookie │   Bounded 1 MB Upload Stream  │   │
│  └────────────────────────┘         └───────────────┬───────────────┘   │
│                                                     │                   │
│       ┌─────────────────────────────────────────────┴───────────────┐   │
│       │               7-Plane Local Discovery Engine                │   │
│       │  1. Source Code (89 rules)    2. Dependencies (53 rules)    │   │
│       │  3. Configs & Hybrid TLS      4. Binaries (39 rules)        │   │
│       │  5. Certs/Keys (39 PQC OIDs)  6. Containers (Docker .tar)   │   │
│       │  7. Authorized Live TLS (SSRF & DNS-rebinding hardened)     │   │
│       └─────────────────────────────┬───────────────────────────────┘   │
│                                     │                                   │
│                                     ▼                                   │
│       ┌─────────────────────────────────────────────────────────────┐   │
│       │   Asset Correlation (SPKI SHA-256) · Mosca / HNDL Scoring   │   │
│       │   CycloneDX 1.6 CBOM (71/71) · Compliance PDF · Waves 1–5   │   │
│       │   SQLite (WAL Mode) · Ed25519 Zero-Leak Sector Attestation  │   │
│       └─────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Discovery Coverage & Verified Ruleset

All counts below are verified directly against `data/nist_status.json`, `data/rules.json`, and `mox/planes/certs.py`:

| Layer | Coverage in Current Codebase |
| :--- | :--- |
| **Algorithm Knowledge Base** | **71 cryptographic algorithms** (classical, deprecated, symmetric, asymmetric, hash, MAC, KDF, and NIST PQC) mapped **71/71** to CycloneDX 1.6 primitives |
| **Protocol Knowledge Base** | **13 protocols** (`SSLv2`–`TLSv1.3`, `DTLSv1.0`–`1.3`, `SSHv1`/`2`, `IKEv1`/`2`) |
| **Source Code Rules** | **89 pattern rules** detecting weak hashes, legacy ciphers/modes, key generation sizes, and classical public-key usage |
| **Dependency & Lockfile Rules** | **53 library rules** across npm (`package.json`, `package-lock.json`, `yarn.lock`), Python (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`), Java (`pom.xml`, `build.gradle`), Go (`go.mod`, `go.sum`), Rust (`Cargo.toml`, `Cargo.lock`), Ruby (`Gemfile`, `Gemfile.lock`), PHP (`composer.json`, `composer.lock`), and .NET (`.csproj`, `packages.config`) |
| **Binary Banner Rules** | **39 rules** identifying embedded cryptographic libraries and legacy versions |
| **X.509 / DER / PKCS#12 OIDs** | **39 PQC & stateful hash-based OIDs** encoded via strict ASN.1 DER TLV + base-128 VLQ: **FIPS 203** (`ML-KEM-512/768/1024`), **FIPS 204** (`ML-DSA-44/65/87` + `Hash-ML-DSA`), **FIPS 205** (`SLH-DSA` + `Hash-SLH-DSA` SHA2/SHAKE 128/192/256), **RFC 8708** (`LMS`/`HSS`), **IETF PKIX** (`XMSS`/`XMSS^MT`), and legacy IBM Dilithium OIDs |
| **Hybrid PQC Detection** | Detects hybrid key-exchange configurations such as **`X25519MLKEM768`** and classifies hybrid posture distinctly from vulnerable classical endpoints |
| **Key-Type Accuracy** | Distinguishes `RSA`, `ECDSA` (with normalized curve names), `DSA`, EdDSA` (Ed25519/Ed448), `X25519`, and **`X448`** |
| **Asset Correlation** | Correlates identical public keys across source, PEM/DER, PKCS#12 keystores, container layers, and live TLS endpoints into **one canonical asset** using SPKI SHA-256 |

---

## Regulatory & Standards Readiness Mapping

MOX does not replace external audits or issue formal regulatory certifications; it produces the **machine-readable inventory, risk-prioritized roadmap, and verifiable evidence** teams need to satisfy internal and regulator-facing readiness reviews:

| Framework / Standard | How MOX Outputs Support Compliance & Readiness |
| :--- | :--- |
| **NIST IR 8547 / FIPS 203, 204, 205** | Classifies all 71 algorithms against current and 2030+ deprecation guidance; flags classical public-key exposure and detects NIST PQC/hybrid transitions |
| **NSA CNSA 2.0** | Surfaces legacy symmetric/hash/protocol usage, highlights long-lived signing/encryption assets, and maps remediation waves toward quantum-resistant replacements |
| **CycloneDX 1.6 (CBOM)** | Generates schema-validated JSON CBOMs with complete primitive mappings and incremental version tracking across scans, overrides, and applied fixes |
| **CERT-In Cyber Security Directions** | Supports asset visibility, cryptographic hygiene tracking, local audit logging, and offline compliance evidence without transmitting telemetry outside India |
| **RBI Cybersecurity Framework** | Provides tamper-evident remediation trails, RBAC separation of duties, scan-to-scan diffing, and executive PDF reporting for internal/external IT audits |
| **EU DORA** | Supports ICT cryptographic asset inventory, third-party dependency crypto visibility, risk prioritization, and reproducible evidence exports |

---

## Enterprise Security & Zero-Trust Design

- **Verifiable Air-Gap (`mox/netguard.py`):** Wraps in-process socket connections to count loopback vs. external outbound calls (`GET /api/netstat` and `/api/health`). Offline scans generate **`0` outbound calls**.
- **Explicit Outbound Opt-In Only:** Remote Git clones (`https://`, `http://`, `ssh://`, `git@host:repo` — `file://`, `ext::`, and `git::` blocked) and non-private live TLS probes require explicit per-scan authorization.
- **SSRF & DNS-Rebinding Hardened TLS Probe:** Single-resolution `getaddrinfo` validation blocks link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), unspecified, multicast, and reserved ranges before connecting to the validated IP with SNI preserved.
- **Private Keys Never Stored:** Private keys in `.key`, `.pem`, `.p8`, and `.p12`/`.pfx` files are parsed purely in memory to derive public metadata and SPKI SHA-256 fingerprints — key material is never written to SQLite, logs, CBOMs, or reports.
- **Strong Auth & Session Revocation:** Argon2id password hashing (`argon2-cffi`) with dummy verification for uniform timing, HttpOnly `SameSite=Strict` JWT cookies with SQLite `jti` revocation on logout, login rate limiting, and server-side RBAC (`admin`, `analyst`, `viewer`) on every endpoint.
- **Leak-Checked Signed Attestations:** Ed25519 attestations carry aggregate counts, readiness score, and CBOM Merkle root only. Both export self-checks and ingestion (`attest.record`) reject invalid signatures, unknown sectors, or any file path, hostname, or IPv4 leak.
- **Memory-Safe Upload & Extraction Pipeline:** Uploaded archives and container `.tar` images stream in 1 MB chunks to temporary storage (configurable `MOX_MAX_UPLOAD_MB` cap, bounded at 2048 MB), extract off the event loop via `asyncio.to_thread`, enforce archive path-traversal limits, and return clean `413`/`507` errors on cap or storage failures.
- **Hardened CORS & Container Runtime:** Rejects wildcard `*` in `MOX_CORS_ORIGINS` when credentials are enabled; runs as non-root user (`mox`) with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, and a built-in Python `HEALTHCHECK`.

---

## Quickstart (1-Command Docker)

```bash
cp .env.example .env
docker compose up --build -d
docker compose exec mox python -m mox create-admin
curl -s http://127.0.0.1:8000/api/health
```

Open **`http://127.0.0.1:8000`** and sign in with the administrator credentials you created.

### Production Hardening Notes
- Set a strong 32+ character `MOX_SECRET` in `.env` (or let MOX auto-generate a `0600` secret inside the persistent volume).
- Put MOX behind HTTPS/TLS termination and set `MOX_COOKIE_SECURE=1`.
- Specify explicit comma-separated origins in `MOX_CORS_ORIGINS` if accessed via a reverse proxy hostname.
- Keep `MOX_HOST=0.0.0.0` / `MOX_PORT=8000` inside Docker (do **not** set `PORT=8000`, which enables hosted-mode loopback restrictions).

---

## Air-Gapped USB / LAN Deployment

**On a connected build host:**
```bash
docker build -t mox-scanner:1.0.0 .
docker save -o mox-scanner-1.0.0.tar mox-scanner:1.0.0
sha256sum mox-scanner-1.0.0.tar > SHA256SUMS.txt
```

**On the offline target host** (transfer `mox-scanner-1.0.0.tar`, `SHA256SUMS.txt`, `compose.offline.yml`, and `.env.example`):
```bash
sha256sum -c SHA256SUMS.txt
docker load -i mox-scanner-1.0.0.tar
cp .env.example .env
docker compose -f compose.offline.yml up -d
docker compose -f compose.offline.yml exec mox python -m mox create-admin
```

`compose.offline.yml` enforces `pull_policy: never` with zero internet calls required.

---

## CLI Reference

For local Python 3.12 execution (`pip install -r requirements.txt`):

```bash
python -m mox create-admin --username admin
python -m mox scan /path/to/repository
python -m mox scan /path/to/repository --probe 127.0.0.1:8443
python -m mox bench /path/to/repository
python -m mox serve --port 8000
```

`mox bench` runs an isolated, temporary-database measurement printing files scanned, elapsed seconds, planes hit, findings, correlated assets, quantum-vulnerable counts, HNDL-exposed counts, and verdict split — zero hardcoded numbers.

---

## Testing & Verification

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m compileall -q mox tests
env -u PORT -u MOX_HOSTED pytest -v
cd web && npm ci && npm run build
```

---

## Product Roadmap & Readiness

| Status | Capability |
| :--- | :--- |
| **Shipped (`e511df7+`)** | 7-plane offline scanner, 71/71 CycloneDX 1.6 CBOM, 39 PQC/stateful OIDs, Mosca/HNDL scoring, safe diff/apply/re-scan fix flow, PDF compliance report, Ed25519 zero-leak attestations, RBAC + JWT revocation + rate limiting, SSRF-hardened TLS probing, concurrent multi-app job queue, streaming uploads, hardened non-root Docker |
| **Next Up** | Light-theme UI unification & full role-based UI gating, interactive clickable flagged lines in the code workbench, CSV CBOM export, and commercial quote/licensing report generation |
| **Enterprise Roadmap** | ML-DSA / hybrid attestation signing with encrypted operator keys, AST / tree-sitter code analysis, Apache/HAProxy/Java policy deep parsing, OCI `index.json` + OS package DB (`dpkg`/`apk`) scanning, and enterprise SSO (OIDC/SAML) |

---

## Commercial & Licensing Model

- **Evaluation & Academic Review:** Free internal evaluation for college incubators, research committees, and prospective design-partner organizations under [`LICENSE`](LICENSE).
- **Enterprise On-Premise License (Planned):** Annual per-application or per-node licensing with air-gapped update bundles, signed compliance reporting, and role-based governance.
- **Pilot PQC Readiness Audits:** Fixed-scope, on-premise discovery engagements delivering a validated CycloneDX 1.6 CBOM, HNDL-prioritized roadmap, and executive compliance PDF.

For security disclosures, see [`SECURITY.md`](SECURITY.md).

---

Copyright (c) 2026 MOX Security. All rights reserved.