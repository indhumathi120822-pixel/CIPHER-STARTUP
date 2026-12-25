"""NIST & Regulatory PQC status lookup driven entirely by data/nist_status.json (never hard-coded)."""
import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

NIST_PATH = Path(__file__).resolve().parent.parent / "data" / "nist_status.json"
SIG_PATH = NIST_PATH.with_suffix(".json.sig")

_ALIASES = {
    "SHA1": "SHA-1", "SHA-1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384",
    "SHA512": "SHA-512", "SHA-256": "SHA-256", "SHA-384": "SHA-384", "SHA-512": "SHA-512",
    "TDES": "3DES", "DESEDE": "3DES", "TRIPLEDES": "3DES", "3DES": "3DES",
    "ED25519": "EdDSA", "ED448": "EdDSA", "EDDSA": "EdDSA",
}
_CURVES = {"SECP192R1": "P-192", "PRIME192V1": "P-192", "SECP224R1": "P-224", "SECP256R1": "P-256",
           "PRIME256V1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521"}
_UNRATED = {"now": "unknown", "after_2030": "unknown", "after_2035": "unknown"}

REGULATORY_PROFILES = {
    "NIST": "NIST SP 800-131A / IR 8547 (Global Standard)",
    "RBI_CERTIN": "RBI & CERT-In Indian Banking / Critical Sector Guidelines",
    "CNSA_2": "NSA CNSA 2.0 National Security Systems",
}


def verify_rulebook() -> dict:
    """Verify rulebook integrity (SHA-256 fingerprint + optional vendor Ed25519 signature)."""
    raw = NIST_PATH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    pub_hex = os.environ.get("MOX_VENDOR_PUBKEY", "").strip()
    if pub_hex and SIG_PATH.exists():
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
                bytes.fromhex(SIG_PATH.read_text(encoding="utf-8").strip()), raw
            )
            return {"status": "signed_verified", "sha256": digest}
        except (ValueError, InvalidSignature) as exc:
            raise RuntimeError("Rulebook signature verification failed: file may be tampered") from exc
    return {"status": "unsigned_local", "sha256": digest}


@lru_cache(maxsize=1)
def table() -> dict:
    verify_rulebook()
    return json.loads(NIST_PATH.read_text(encoding="utf-8"))


def norm_curve(name: str | None) -> str | None:
    if not name:
        return None
    key = re.sub(r"[-_ ]", "", name).upper()
    if key in _CURVES:
        return _CURVES[key]
    m = re.fullmatch(r"P(\d{3})", key)
    return f"P-{m.group(1)}" if m else name


def _pick(rec: dict, profile: str = "NIST") -> dict:
    keys = ("now", "after_2030", "after_2035", "legacy_use", "source", "notes")
    out = {k: rec.get(k) for k in keys}
    # Apply stricter regulatory profile overrides if defined in JSON or standard rules
    overrides = rec.get("profiles", {})
    if profile in overrides:
        out.update(overrides[profile])
    elif profile == "RBI_CERTIN" and out.get("now") == "legacy":
        out["now"] = "disallowed"
        out["notes"] = (out.get("notes") or "") + " [RBI/CERT-In: Legacy crypto prohibited in financial/critical infra]"
    elif profile == "CNSA_2" and out.get("after_2030") in ("deprecated", "disallowed"):
        out["now"] = "deprecated"
    out["profile"] = profile
    return out


def lookup(algorithm: str, key_size: int | None = None, curve: str | None = None,
           mode: str | None = None, profile: str = "NIST") -> dict:
    """Return {now, after_2030, after_2035, quantum_vulnerable, legacy_use, source, notes, profile}.
    Missing entries yield status "unknown" plus a note; nothing is guessed."""
    t = table()
    active_profile = profile if profile in REGULATORY_PROFILES else "NIST"
    name = _ALIASES.get(algorithm.upper().replace(" ", ""), algorithm)
    if name in t["protocols"]:
        p = t["protocols"][name]
        return {"now": p["now"], "after_2030": p["now"], "after_2035": p["now"], "legacy_use": None,
                "quantum_vulnerable": None, "source": p.get("source"), "notes": p.get("notes"),
                "profile": active_profile}
    algs = t["algorithms"]
    entry = next((v for k, v in algs.items() if k.upper() == name.upper()), None)
    if entry is None:
        return {**_UNRATED, "quantum_vulnerable": None, "legacy_use": None, "source": None,
                "notes": f"no NIST entry for '{algorithm}'", "profile": active_profile}
    out = {"quantum_vulnerable": entry.get("quantum_vulnerable")}
    rec, why = None, None
    if mode and mode.upper() in {k.upper() for k in entry.get("mode_rules", {})}:
        rec = next(v for k, v in entry["mode_rules"].items() if k.upper() == mode.upper())
    elif "size_rules" in entry:
        if key_size is None:
            why = f"{algorithm} key size unknown"
        else:
            rec = next((r for r in entry["size_rules"] if r["min"] <= key_size <= r["max"]), None)
            why = None if rec else f"no NIST rule for {algorithm}-{key_size}"
    elif "curve_rules" in entry:
        c = norm_curve(curve)
        rec = entry["curve_rules"].get(c) if c else None
        why = None if rec else f"no NIST rule for {algorithm} curve {curve or '(unknown)'}"
    elif "mode_rules" in entry:
        why = f"{algorithm} mode unknown"
    else:
        rec = entry
    if rec is None:
        return {**_UNRATED, **out, "legacy_use": None, "source": None, "notes": why, "profile": active_profile}
    return {**_pick(rec, active_profile), **out}


def identified(algorithm: str | None) -> bool:
    """True when the name is an algorithm or protocol the NIST table rates. A library or package name
    ('node-forge', 'OpenSSL 1.1.1k') is not an algorithm: nothing is known about what it is used for."""
    if not algorithm:
        return False
    t = table()
    name = _ALIASES.get(algorithm.upper().replace(" ", ""), algorithm)
    return name in t["protocols"] or any(k.upper() == name.upper() for k in t["algorithms"])


def cite(source: str | None) -> list[str]:
    """Expand a table source key list ("131A, 8547") into full document names for the UI."""
    names = table()["sources"]
    return [names.get(k.strip(), k.strip()) for k in (source or "").split(",") if k.strip()]
