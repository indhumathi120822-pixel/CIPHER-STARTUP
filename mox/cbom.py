"""CycloneDX 1.6 CBOM (SPEC section 10) + migration roadmap. Metadata only: no key material."""
import json
import uuid
from datetime import datetime, timezone

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

VERSION = "0.4.0"
_PRIMITIVE = {
    # Asymmetric PKE / Signatures / Key Agreement / KEM
    "RSA": "pke",
    "ElGamal": "pke",
    "ECDSA": "signature",
    "EdDSA": "signature",
    "Ed25519": "signature",
    "Ed448": "signature",
    "DSA": "signature",
    "SM2": "signature",
    "ML-DSA": "signature",
    "ML-DSA-44": "signature",
    "ML-DSA-65": "signature",
    "ML-DSA-87": "signature",
    "SLH-DSA": "signature",
    "FN-DSA": "signature",
    "LMS": "signature",
    "XMSS": "signature",
    "ECDH": "key-agree",
    "DH": "key-agree",
    "X25519": "key-agree",
    "X448": "key-agree",
    "ML-KEM": "kem",
    "ML-KEM-512": "kem",
    "ML-KEM-768": "kem",
    "ML-KEM-1024": "kem",
    "HQC": "kem",
    "X25519MLKEM768": "kem",
    "SecP256r1MLKEM768": "kem",
    "SecP384r1MLKEM1024": "kem",
    # Hashes & XOFs
    "MD2": "hash",
    "MD4": "hash",
    "MD5": "hash",
    "RIPEMD-160": "hash",
    "SM3": "hash",
    "SHA-1": "hash",
    "SHA-224": "hash",
    "SHA-256": "hash",
    "SHA-384": "hash",
    "SHA-512": "hash",
    "SHA3": "hash",
    "SHA3-224": "hash",
    "SHA3-256": "hash",
    "SHA3-384": "hash",
    "SHA3-512": "hash",
    "BLAKE2": "hash",
    "BLAKE3": "hash",
    "SHAKE128": "xof",
    "SHAKE256": "xof",
    # MACs
    "CMAC": "mac",
    "HMAC-MD5": "mac",
    "HMAC-SHA1": "mac",
    "HMAC-SHA256": "mac",
    "HMAC-SHA384": "mac",
    "HMAC-SHA512": "mac",
    # KDFs / Password Hashing
    "HKDF": "kdf",
    "PBKDF2": "kdf",
    "Argon2": "kdf",
    "Bcrypt": "kdf",
    "Scrypt": "kdf",
    # Symmetric Block / Stream / AEAD Ciphers
    "DES": "block-cipher",
    "3DES": "block-cipher",
    "AES": "block-cipher",
    "Blowfish": "block-cipher",
    "Camellia": "block-cipher",
    "IDEA": "block-cipher",
    "RC2": "block-cipher",
    "SEED": "block-cipher",
    "SM4": "block-cipher",
    "Twofish": "block-cipher",
    "RC4": "stream-cipher",
    "ChaCha20": "stream-cipher",
    "ChaCha20-Poly1305": "ae",
}
_MODES = {"ECB", "CBC", "GCM", "CCM", "CTR", "OFB", "CFB"}
_MODES_LOWER = {m.lower() for m in _MODES}
WAVE_NAMES = ["Act now", "Plan", "Engineer agility", "Hybrid deploy", "Validate & attest"]
WAVE_GOALS = [
    "Critical assets: act first",
    "High exposure: plan and prepare",
    "Medium: engineer crypto-agility",
    "Low: deploy hybrid PQC",
    "Accepted / monitored: validate and attest",
]


def _load(conn, scan_id: int) -> list[dict]:
    """Batch-load assets and all their linked findings in 2 queries (no N+1)."""
    asset_rows = conn.execute(
        "SELECT * FROM assets WHERE scan_id=? ORDER BY id", (scan_id,)
    ).fetchall()
    if not asset_rows:
        return []

    findings_by_asset: dict[int, list[dict]] = {}
    joined = conn.execute(
        "SELECT l.asset_id AS _asset_id, f.* FROM findings f "
        "JOIN asset_locations l ON l.finding_id = f.id "
        "JOIN assets a ON a.id = l.asset_id "
        "WHERE a.scan_id = ? "
        "ORDER BY l.asset_id, f.file, f.line",
        (scan_id,),
    ).fetchall()
    for row in joined:
        fd = dict(row)
        aid = fd.pop("_asset_id")
        findings_by_asset.setdefault(aid, []).append(fd)

    out = []
    for r in asset_rows:
        d = json.loads(r["data"])
        d["id"] = r["id"]
        d["findings"] = findings_by_asset.get(r["id"], [])
        out.append(d)
    return sorted(out, key=lambda a: -a["score"])


def _kinds(a: dict) -> set:
    return {json.loads(f["meta"] or "{}").get("kind") for f in a["findings"]}


def _crypto(a: dict) -> dict:
    alg, size, kinds = a["algorithm"], a["key_size"], _kinds(a)
    if "private_key" in kinds:
        rm = {"type": "private-key"}
        if size:
            rm["size"] = size
        return {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rm}
    if "certificate" in kinds and alg in _PRIMITIVE:
        return {"assetType": "certificate", "certificateProperties": {"certificateFormat": "X.509"}}
    if alg.startswith(("TLSv", "SSLv")):
        return {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": alg.split("v", 1)[1]}}
    ap = {"primitive": _PRIMITIVE.get(alg, "other")}
    f = a["findings"][0] if a["findings"] else {}
    if size and alg in _PRIMITIVE:
        ap["parameterSetIdentifier"] = str(size)
    if f.get("curve"):
        ap["curve"] = f["curve"]
    if f.get("mode") and f["mode"].lower() in _MODES_LOWER:
        ap["mode"] = f["mode"].lower()
    if a["breakdown"]["quantum_vulnerable"]:
        ap["nistQuantumSecurityLevel"] = 0
    return {"assetType": "algorithm", "algorithmProperties": ap}


def _component(a: dict) -> dict:
    f = a["findings"][0] if a["findings"] else {}
    b = a["breakdown"]
    props = {
        "nist_now": f.get("nist_now"),
        "nist_2030": f.get("nist_2030"),
        "nist_2035": f.get("nist_2035"),
        "score": a["score"],
        "tier": a["tier"],
        "verdict": a["verdict"],
        "wave": a["wave"],
        "confidence": b["confidence"],
        "evidence": b["evidence"],
        "locations": len(a["findings"]),
    }
    if a.get("priority_override"):
        props["priorityOverride"] = a["priority_override"]
    if a.get("owner"):
        props["owner"] = a["owner"]
    if a.get("status"):
        props["status"] = a["status"]
    if a.get("notes"):
        props["note"] = a["notes"]
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"mox-asset-{a['id']}",
        "name": a["label"],
        "cryptoProperties": _crypto(a),
        "properties": [{"name": f"mox:{k}", "value": str(v)} for k, v in props.items()],
    }


def type_counts(conn, scan_id: int) -> dict:
    """Artefacts by type, from the same classifier the CBOM export uses. A non-primitive name
    (OpenSSL, node-forge, ...) exported as algorithm/other is a crypto library."""
    out = {"algorithms": 0, "keys": 0, "certificates": 0, "protocols": 0, "libraries": 0}
    for a in _load(conn, scan_id):
        t = _crypto(a)["assetType"]
        if t == "algorithm":
            out["algorithms" if a["algorithm"] in _PRIMITIVE else "libraries"] += 1
        else:
            out[{"related-crypto-material": "keys", "certificate": "certificates", "protocol": "protocols"}[t]] += 1
    return out


def build(conn, scan_id: int, version: int = 1) -> dict:
    scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    assets = _load(conn, scan_id)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": version,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "MOX", "version": VERSION}]},
            "component": {
                "type": "application",
                "bom-ref": "mox-target",
                "name": scan["target"].replace("\\", "/").rstrip("/").rsplit("/", 1)[-1],
            },
        },
        "components": [_component(a) for a in assets],
    }


def validate(bom: dict) -> list[str]:
    """Empty list = valid against the CycloneDX 1.6 JSON schema (strict)."""
    err = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom))
    return [] if err is None else [str(err)]


def roadmap(conn, scan_id: int) -> list[dict]:
    assets = _load(conn, scan_id)
    waves = []
    for i, name in enumerate(WAVE_NAMES, 1):
        mine = [a for a in assets if a["wave"] == i]
        waves.append({
            "wave": i,
            "name": name,
            "goal": WAVE_GOALS[i - 1],
            "count": len(mine),
            "assets": [
                {
                    "id": a["id"],
                    "label": a["label"],
                    "tier": a["tier"],
                    "verdict": a["verdict"],
                    "score": a["score"],
                    "replacement": (a["replacements"][0]["to"] if a["replacements"] else None),
                }
                for a in mine
            ],
        })
    return waves